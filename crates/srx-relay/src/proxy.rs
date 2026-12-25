//! Outbound HTTP `CONNECT` and `SOCKS5` (`ATYP=0x03`) proxy clients (`CLB-09`).

use crate::RelayError;
use srx_proto::EgressTier;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Default timeout for outbound HTTP `CONNECT` and `SOCKS5` proxy handshakes.
pub const DEFAULT_PROXY_TIMEOUT_MS: u64 = 10_000;

/// Rejects outbound proxy dials in [`EgressTier::AirgapLocal`].
fn check_egress(egress: EgressTier) -> Result<(), RelayError> {
    if egress == EgressTier::AirgapLocal {
        return Err(RelayError::AirgapBlocked);
    }
    Ok(())
}

fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    let looks_numeric = labels.iter().all(|l| {
        !l.is_empty()
            && (l.bytes().all(|b| b.is_ascii_digit())
                || ((l.starts_with("0x") || l.starts_with("0X"))
                    && l.len() > 2
                    && l[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    });
    if !looks_numeric {
        return false;
    }
    if labels.len() != 4 {
        return true;
    }
    labels.iter().any(|l| {
        l.starts_with("0x")
            || l.starts_with("0X")
            || (l.len() > 1 && l.starts_with('0'))
            || l.parse::<u8>().is_err()
    })
}

fn validate_proxy_target(target_host: &str, target_port: u16) -> Result<(), RelayError> {
    if target_port == 0
        || target_host.is_empty()
        || target_host.len() > 253
        || !target_host.is_ascii()
        || target_host.chars().any(|c| {
            c == '\0'
                || c.is_whitespace()
                || c.is_control()
                || matches!(c, '/' | '\\' | '@' | '?' | '#')
        })
    {
        return Err(RelayError::ConfigInvalid {
            detail: "invalid proxy target host or port".to_owned(),
        });
    }
    if target_host.starts_with('[') {
        let Some(inner) = target_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        else {
            return Err(RelayError::ConfigInvalid {
                detail: "unterminated bracketed IPv6 proxy target".to_owned(),
            });
        };
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(RelayError::ConfigInvalid {
                detail: "invalid IPv6 proxy target host".to_owned(),
            });
        }
        return Ok(());
    }
    if target_host.contains(':')
        || target_host.starts_with('.')
        || target_host.ends_with('.')
        || target_host.starts_with('-')
        || target_host.ends_with('-')
        || target_host.contains("..")
        || !target_host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || is_non_canonical_numeric_ipv4(target_host)
    {
        return Err(RelayError::ConfigInvalid {
            detail: "invalid proxy target host syntax".to_owned(),
        });
    }
    for label in target_host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(RelayError::ConfigInvalid {
                detail: "invalid proxy target DNS label".to_owned(),
            });
        }
    }
    Ok(())
}

/// Dials `target_host:target_port` through an HTTP `CONNECT` proxy without local DNS lookup.
pub async fn connect_via_http_proxy(
    egress: EgressTier,
    proxy_addr: SocketAddr,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, RelayError> {
    check_egress(egress)?;
    if proxy_addr.port() == 0 || proxy_addr.ip().is_unspecified() {
        return Err(RelayError::ConfigInvalid {
            detail: "HTTP proxy address must be specified with non-zero port".to_owned(),
        });
    }
    validate_proxy_target(target_host, target_port)?;

    let timeout = Duration::from_millis(DEFAULT_PROXY_TIMEOUT_MS);
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(proxy_addr)
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let req = format!(
            "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;

        let mut resp = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        while resp.len() < 4096 {
            let n = stream
                .read(&mut byte)
                .await
                .map_err(|e| RelayError::Io(e.to_string()))?;
            if n == 0 {
                return Err(RelayError::Io(
                    "HTTP proxy closed during CONNECT".to_owned(),
                ));
            }
            resp.push(byte[0]);
            if resp.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if resp.contains(&0) {
            return Err(RelayError::Io(
                "HTTP proxy response contains embedded NUL byte".to_owned(),
            ));
        }
        if !resp.ends_with(b"\r\n\r\n") {
            return Err(RelayError::Io(
                "HTTP proxy header exceeds limit or lacks terminator".to_owned(),
            ));
        }
        let header = std::str::from_utf8(&resp).map_err(|_| {
            RelayError::Io("HTTP proxy response headers are not valid UTF-8".to_owned())
        })?;
        let raw_bytes = header.as_bytes();
        for (i, &b) in raw_bytes.iter().enumerate() {
            if b == b'\r' && raw_bytes.get(i + 1) != Some(&b'\n') {
                return Err(RelayError::Io(
                    "HTTP proxy response contains bare CR".to_owned(),
                ));
            }
            if b == b'\n' && (i == 0 || raw_bytes[i - 1] != b'\r') {
                return Err(RelayError::Io(
                    "HTTP proxy response contains bare LF".to_owned(),
                ));
            }
        }
        let mut lines = header.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let mut parts = status_line.split(' ');
        let version_ok = matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0"));
        let code_ok = parts.next() == Some("200");
        if !(version_ok && code_ok) {
            let safe_status = sanitize_status_line(status_line);
            return Err(RelayError::Io(format!(
                "HTTP CONNECT rejected: {safe_status}"
            )));
        }
        for hdr_line in lines {
            if hdr_line.is_empty() {
                break;
            }
            if let Some((name, val)) = hdr_line.split_once(':') {
                let name_low = name.trim().to_ascii_lowercase();
                if name_low == "transfer-encoding" {
                    return Err(RelayError::Io(
                        "HTTP CONNECT 200 response must not carry Transfer-Encoding".to_owned(),
                    ));
                }
                if name_low == "content-length" && val.trim() != "0" {
                    return Err(RelayError::Io(
                        "HTTP CONNECT 200 response must not carry non-zero Content-Length"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(stream)
    })
    .await
    .map_err(|_| RelayError::Io("HTTP proxy CONNECT timed out".to_owned()))?
}

/// Dials `target_host:target_port` through `SOCKS5` using `ATYP=0x03` (zero local DNS leak).
pub async fn connect_via_socks5_domain(
    egress: EgressTier,
    proxy_addr: SocketAddr,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, RelayError> {
    check_egress(egress)?;
    if proxy_addr.port() == 0 || proxy_addr.ip().is_unspecified() {
        return Err(RelayError::ConfigInvalid {
            detail: "SOCKS5 proxy address must be specified with non-zero port".to_owned(),
        });
    }
    if target_host.starts_with('[') {
        return Err(RelayError::ConfigInvalid {
            detail: "SOCKS5 ATYP=0x03 does not accept bracketed IPv6 literals".to_owned(),
        });
    }
    validate_proxy_target(target_host, target_port)?;
    let host_bytes = target_host.as_bytes();

    let timeout = Duration::from_millis(DEFAULT_PROXY_TIMEOUT_MS);
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(proxy_addr)
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;

        // Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth).
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let mut choice = [0u8; 2];
        stream
            .read_exact(&mut choice)
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        if choice != [0x05, 0x00] {
            return Err(RelayError::Io(
                "SOCKS5 method negotiation failed".to_owned(),
            ));
        }

        // CONNECT request with ATYP=0x03 (domain name verbatim; zero local DNS).
        let mut req = Vec::with_capacity(7 + host_bytes.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
        req.extend_from_slice(host_bytes);
        req.extend_from_slice(&target_port.to_be_bytes());
        stream
            .write_all(&req)
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;

        let mut reply = [0u8; 4];
        stream
            .read_exact(&mut reply)
            .await
            .map_err(|e| RelayError::Io(e.to_string()))?;
        if reply[0] != 0x05 || reply[1] != 0x00 || reply[2] != 0x00 {
            return Err(RelayError::Io(format!(
                "SOCKS5 CONNECT rejected with status {} rsv {}",
                reply[1], reply[2]
            )));
        }

        match reply[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                stream
                    .read_exact(&mut rest)
                    .await
                    .map_err(|e| RelayError::Io(e.to_string()))?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                stream
                    .read_exact(&mut rest)
                    .await
                    .map_err(|e| RelayError::Io(e.to_string()))?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream
                    .read_exact(&mut len)
                    .await
                    .map_err(|e| RelayError::Io(e.to_string()))?;
                if len[0] == 0 {
                    return Err(RelayError::Io(
                        "SOCKS5 reply has empty ATYP=0x03 domain".to_owned(),
                    ));
                }
                let mut rest = vec![0u8; usize::from(len[0]) + 2];
                stream
                    .read_exact(&mut rest)
                    .await
                    .map_err(|e| RelayError::Io(e.to_string()))?;
            }
            other => {
                return Err(RelayError::Io(format!(
                    "SOCKS5 reply has invalid ATYP {other}"
                )));
            }
        }

        Ok(stream)
    })
    .await
    .map_err(|_| RelayError::Io("SOCKS5 proxy CONNECT timed out".to_owned()))?
}

fn sanitize_status_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(128));
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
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
            _ => {
                if !ch.is_control() && !crate::is_invisible_format(ch) {
                    out.push(ch);
                    if out.chars().count() >= 128 {
                        break;
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod proxy_hardening_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn rejects_unspecified_proxy_addrs_and_strips_ansi_from_status() {
        let unspec = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);
        assert!(
            connect_via_http_proxy(EgressTier::InternetRelay, unspec, "example.com", 443)
                .await
                .is_err()
        );
        assert!(
            connect_via_socks5_domain(EgressTier::InternetRelay, unspec, "example.com", 443)
                .await
                .is_err()
        );
        assert_eq!(
            sanitize_status_line("HTTP/1.1 403 \x1b[31mDenied\x1b[0m"),
            "HTTP/1.1 403 Denied"
        );
    }
}
