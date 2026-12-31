#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Clean-room pure-Rust `BEP 52` BitTorrent v2 peer-wire and HTTP tracker engine (`ADR-0016`).
//!
//! Default-off (`--features blob-bt`). Uses zero external BitTorrent crates, zero `aws-lc-rs`,
//! zero `MPL-2.0`, and enforces post-DNS SSRF checks, `udp://` tracker denial, mandatory piece
//! verification before `Have` broadcast, and public leech-then-stop upload caps.

use crate::CollabError;
pub use crate::bencode::{
    BEP52_BLOCK_BYTES, compute_bep52_merkle_root_from_pieces, compute_bep52_piece_hash,
};
use crate::bencode::{
    BencodeValue, Bep52FileEntry, ParsedBep52Torrent, bep52_piece_leaves, bep52_piece_pad,
    bep52_sha256_pair, decode_bencode, decode_bencode_prefix, encode_bencode,
    parse_bep52_info_dict, validate_file_list_collisions, validate_torrent_rel_path,
};
use crate::swarm::sanitize_url_for_audit;
use sha2::{Digest, Sha256};
use srx_proto::{
    BlobAuditCounters, EgressTier, MAX_BLOB_FILE_COUNT, MAX_BLOB_PIECE_COUNT,
    MAX_BLOB_PIECE_LENGTH, MIN_BLOB_PIECE_LENGTH,
};
use srx_sandbox::{SsrfPolicy, check_ip_with_policy};
use srx_sandbox_sys::{apply_nocache_hint, flush_and_drop_page_cache};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use uuid::Uuid;

/// Maximum `BEP 52` `HashRequest` chunk length per message (`512` hashes).
pub const BEP52_MAX_HASH_REQUEST_LEN: usize = 512;

/// Standard 19-byte BitTorrent protocol identifier string.
pub const BT_PROTOCOL_STRING: &[u8] = b"BitTorrent protocol";

/// Fixed BitTorrent handshake length in bytes (`1 + 19 + 8 + 20 + 20 = 68`).
pub const BT_HANDSHAKE_LEN: usize = 68;

/// Reserved-byte bit marking `BEP 10` Extension Protocol support (`reserved[5] & 0x10`).
pub const BT_EXT_BIT_BEP10: u8 = 0x10;

/// Reserved-byte bit marking `BEP 52` BitTorrent v2 support (`reserved[7] & 0x10`).
pub const BT_EXT_BIT_V2: u8 = 0x10;

/// Local `BEP 10` extension ID assigned to `BEP 9` `ut_metadata`.
pub const UT_METADATA_EXT_ID: u8 = 1;

/// Fixed `BEP 9` `ut_metadata` piece size (`16 KiB`).
pub const UT_METADATA_PIECE_BYTES: usize = 16 * 1024;

/// Maximum permitted `BEP 9` `ut_metadata` payload size (`16 MiB`).
pub const MAX_UT_METADATA_BYTES: usize = crate::bencode::MAX_BENCODE_METADATA_BYTES;

const UT_METADATA_MSG_REQUEST: i64 = 0;
const UT_METADATA_MSG_DATA: i64 = 1;
const UT_METADATA_MSG_REJECT: i64 = 2;

/// Maximum permitted peer-wire frame payload length (`2 MiB`).
pub const MAX_BT_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
const BT_READ_CHUNK_BYTES: usize = 64 * 1024;
const BT_STACK_CHUNK_BYTES: usize = 16 * 1024;

use srx_proto::is_invisible_or_control as is_unsafe_path_char;

/// Maximum permitted `BEP 52` piece length (`64 MiB`).
pub const MAX_BT_PIECE_BYTES: u32 = 64 * 1024 * 1024;

/// Maximum permitted tracker URL length (`2 KiB`).
pub const MAX_TRACKER_URL_BYTES: usize = 2_048;

const MAX_TRACKER_CHUNKS: usize = 4_096;
const MAX_TRACKER_PEERS: usize = 2_048;
const MAX_TRACKER_FAILURE_REASON_BYTES: usize = 256;
const MAX_TRACKER_HEADER_LINES: usize = 128;

/// Standard `BEP 15` UDP tracker protocol magic ID (`0x0000_0417_2710_1980`).
pub const BEP15_PROTOCOL_ID: u64 = 0x0000_0417_2710_1980;
const BEP15_ACTION_CONNECT: u32 = 0;
const BEP15_ACTION_ANNOUNCE: u32 = 1;
const BEP15_ACTION_ERROR: u32 = 3;
const BEP15_EVENT_STARTED: u32 = 2;

/// Maximum accepted `BEP 15` UDP tracker response packet size (`16 KiB`).
pub const MAX_UDP_TRACKER_PACKET_BYTES: usize = 16 * 1024;

/// Default public leech-then-stop upload ratio ceiling (`1.0x` = `10_000` bps).
pub const DEFAULT_PUBLIC_UPLOAD_RATIO_BPS: u32 = 10_000;

const MSG_CHOKE: u8 = 0;
const MSG_UNCHOKE: u8 = 1;
const MSG_INTERESTED: u8 = 2;
const MSG_NOT_INTERESTED: u8 = 3;
const MSG_HAVE: u8 = 4;
const MSG_BITFIELD: u8 = 5;
const MSG_REQUEST: u8 = 6;
const MSG_PIECE: u8 = 7;
const MSG_CANCEL: u8 = 8;
const MSG_EXTENDED: u8 = 20;
const MSG_HASH_REQUEST: u8 = 21;
const MSG_HASHES: u8 = 22;
const MSG_HASH_REJECT: u8 = 23;

/// Parsed 68-byte BitTorrent v2 peer handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtHandshake {
    pub reserved: [u8; 8],
    pub info_hash_v2_trunc: [u8; 20],
    pub peer_id: [u8; 20],
}

impl BtHandshake {
    /// Constructs a `BEP 52` v2 handshake carrying `BEP 10` support and the first 20 bytes of
    /// `btmh_sha256`.
    pub fn new_v2(btmh_sha256: [u8; 32], peer_id: [u8; 20]) -> Self {
        let mut reserved = [0u8; 8];
        reserved[5] = BT_EXT_BIT_BEP10;
        reserved[7] = BT_EXT_BIT_V2;
        let mut info_hash_v2_trunc = [0u8; 20];
        info_hash_v2_trunc.copy_from_slice(&btmh_sha256[..20]);
        Self {
            reserved,
            info_hash_v2_trunc,
            peer_id,
        }
    }

    /// Returns `true` when the peer advertises `BEP 10` Extension Protocol capability.
    pub const fn supports_ext(&self) -> bool {
        (self.reserved[5] & BT_EXT_BIT_BEP10) != 0
    }

    /// Returns `true` when the peer advertises `BEP 52` v2 capability.
    pub const fn supports_v2(&self) -> bool {
        (self.reserved[7] & BT_EXT_BIT_V2) != 0
    }

    /// Encodes the handshake into its fixed 68-byte wire form.
    pub fn encode(&self) -> [u8; BT_HANDSHAKE_LEN] {
        let mut out = [0u8; BT_HANDSHAKE_LEN];
        out[0] = BT_PROTOCOL_STRING.len() as u8;
        out[1..20].copy_from_slice(BT_PROTOCOL_STRING);
        out[20..28].copy_from_slice(&self.reserved);
        out[28..48].copy_from_slice(&self.info_hash_v2_trunc);
        out[48..68].copy_from_slice(&self.peer_id);
        out
    }

    /// Validates and decodes a 68-byte wire handshake.
    pub fn decode(raw: &[u8; BT_HANDSHAKE_LEN]) -> Result<Self, CollabError> {
        if raw[0] as usize != BT_PROTOCOL_STRING.len() || &raw[1..20] != BT_PROTOCOL_STRING {
            return Err(CollabError::Transport(
                "invalid BitTorrent protocol string in handshake".to_owned(),
            ));
        }
        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&raw[20..28]);
        let mut info_hash_v2_trunc = [0u8; 20];
        info_hash_v2_trunc.copy_from_slice(&raw[28..48]);
        let mut peer_id = [0u8; 20];
        peer_id.copy_from_slice(&raw[48..68]);
        Ok(Self {
            reserved,
            info_hash_v2_trunc,
            peer_id,
        })
    }
}

/// Framed BitTorrent peer-wire message subset (`BEP 3` + `BEP 52` hash messages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtMessage {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have {
        piece_index: u32,
    },
    Bitfield(Vec<u8>),
    Request {
        index: u32,
        begin: u32,
        length: u32,
    },
    Piece {
        index: u32,
        begin: u32,
        block: Vec<u8>,
    },
    Cancel {
        index: u32,
        begin: u32,
        length: u32,
    },
    Extended {
        ext_id: u8,
        payload: Vec<u8>,
    },
    HashRequest {
        pieces_root: [u8; 32],
        base_layer: u32,
        index: u32,
        length: u32,
        proof_layers: u32,
    },
    Hashes {
        pieces_root: [u8; 32],
        base_layer: u32,
        index: u32,
        length: u32,
        proof_layers: u32,
        hashes: Vec<[u8; 32]>,
    },
    HashReject {
        pieces_root: [u8; 32],
        base_layer: u32,
        index: u32,
        length: u32,
        proof_layers: u32,
    },
}

impl BtMessage {
    /// Encodes the message body (without the 4-byte length prefix).
    pub fn encode_payload(&self) -> Result<Vec<u8>, CollabError> {
        let mut out = Vec::new();
        match self {
            Self::KeepAlive => {}
            Self::Choke => out.push(MSG_CHOKE),
            Self::Unchoke => out.push(MSG_UNCHOKE),
            Self::Interested => out.push(MSG_INTERESTED),
            Self::NotInterested => out.push(MSG_NOT_INTERESTED),
            Self::Have { piece_index } => {
                out.push(MSG_HAVE);
                out.extend_from_slice(&piece_index.to_be_bytes());
            }
            Self::Bitfield(bits) => {
                out.push(MSG_BITFIELD);
                out.extend_from_slice(bits);
            }
            Self::Request {
                index,
                begin,
                length,
            } => {
                out.push(MSG_REQUEST);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&begin.to_be_bytes());
                out.extend_from_slice(&length.to_be_bytes());
            }
            Self::Piece {
                index,
                begin,
                block,
            } => {
                out.push(MSG_PIECE);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&begin.to_be_bytes());
                out.extend_from_slice(block);
            }
            Self::Cancel {
                index,
                begin,
                length,
            } => {
                out.push(MSG_CANCEL);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&begin.to_be_bytes());
                out.extend_from_slice(&length.to_be_bytes());
            }
            Self::Extended { ext_id, payload } => {
                out.push(MSG_EXTENDED);
                out.push(*ext_id);
                out.extend_from_slice(payload);
            }
            Self::HashRequest {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => {
                out.push(MSG_HASH_REQUEST);
                encode_hash_header(
                    &mut out,
                    pieces_root,
                    *base_layer,
                    *index,
                    *length,
                    *proof_layers,
                );
            }
            Self::Hashes {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
                hashes,
            } => {
                out.push(MSG_HASHES);
                encode_hash_header(
                    &mut out,
                    pieces_root,
                    *base_layer,
                    *index,
                    *length,
                    *proof_layers,
                );
                for h in hashes {
                    out.extend_from_slice(h);
                }
            }
            Self::HashReject {
                pieces_root,
                base_layer,
                index,
                length,
                proof_layers,
            } => {
                out.push(MSG_HASH_REJECT);
                encode_hash_header(
                    &mut out,
                    pieces_root,
                    *base_layer,
                    *index,
                    *length,
                    *proof_layers,
                );
            }
        }
        if out.len() > MAX_BT_MESSAGE_BYTES {
            return Err(CollabError::Transport(format!(
                "bt message exceeds {MAX_BT_MESSAGE_BYTES} bytes"
            )));
        }
        Ok(out)
    }

    /// Decodes a message payload (without the 4-byte length prefix).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CollabError> {
        if payload.len() > MAX_BT_MESSAGE_BYTES {
            return Err(CollabError::Transport(format!(
                "bt message exceeds {MAX_BT_MESSAGE_BYTES} bytes"
            )));
        }
        if payload.is_empty() {
            return Ok(Self::KeepAlive);
        }
        let id = payload[0];
        let body = &payload[1..];
        match id {
            MSG_CHOKE if body.is_empty() => Ok(Self::Choke),
            MSG_UNCHOKE if body.is_empty() => Ok(Self::Unchoke),
            MSG_INTERESTED if body.is_empty() => Ok(Self::Interested),
            MSG_NOT_INTERESTED if body.is_empty() => Ok(Self::NotInterested),
            MSG_HAVE if body.len() == 4 => Ok(Self::Have {
                piece_index: read_u32_be(body, 0)?,
            }),
            MSG_BITFIELD => Ok(Self::Bitfield(body.to_vec())),
            MSG_REQUEST if body.len() == 12 => Ok(Self::Request {
                index: read_u32_be(body, 0)?,
                begin: read_u32_be(body, 4)?,
                length: read_u32_be(body, 8)?,
            }),
            MSG_PIECE if body.len() >= 8 => Ok(Self::Piece {
                index: read_u32_be(body, 0)?,
                begin: read_u32_be(body, 4)?,
                block: body[8..].to_vec(),
            }),
            MSG_CANCEL if body.len() == 12 => Ok(Self::Cancel {
                index: read_u32_be(body, 0)?,
                begin: read_u32_be(body, 4)?,
                length: read_u32_be(body, 8)?,
            }),
            MSG_EXTENDED if !body.is_empty() => Ok(Self::Extended {
                ext_id: body[0],
                payload: body[1..].to_vec(),
            }),
            MSG_HASH_REQUEST if body.len() == 48 => {
                let (pieces_root, base_layer, index, length, proof_layers) =
                    decode_hash_header(body)?;
                Ok(Self::HashRequest {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                })
            }
            MSG_HASHES if body.len() >= 48 && (body.len() - 48).is_multiple_of(32) => {
                let (pieces_root, base_layer, index, length, proof_layers) =
                    decode_hash_header(body)?;
                let mut hashes = Vec::with_capacity((body.len() - 48) / 32);
                for chunk in body[48..].as_chunks::<32>().0 {
                    hashes.push(*chunk);
                }
                Ok(Self::Hashes {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                    hashes,
                })
            }
            MSG_HASH_REJECT if body.len() == 48 => {
                let (pieces_root, base_layer, index, length, proof_layers) =
                    decode_hash_header(body)?;
                Ok(Self::HashReject {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                })
            }
            other => Err(CollabError::Transport(format!(
                "invalid or malformed bt message id {other} (len={})",
                body.len()
            ))),
        }
    }
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Result<u32, CollabError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| CollabError::Transport("truncated u32 in bt message".to_owned()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| CollabError::Transport("invalid u32 slice".to_owned()))?;
    Ok(u32::from_be_bytes(arr))
}

fn encode_hash_header(
    out: &mut Vec<u8>,
    pieces_root: &[u8; 32],
    base_layer: u32,
    index: u32,
    length: u32,
    proof_layers: u32,
) {
    out.extend_from_slice(pieces_root);
    out.extend_from_slice(&base_layer.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&proof_layers.to_be_bytes());
}

fn decode_hash_header(body: &[u8]) -> Result<([u8; 32], u32, u32, u32, u32), CollabError> {
    let root_slice = body
        .get(0..32)
        .ok_or_else(|| CollabError::Transport("truncated pieces_root".to_owned()))?;
    let pieces_root: [u8; 32] = root_slice
        .try_into()
        .map_err(|_| CollabError::Transport("invalid pieces_root".to_owned()))?;
    Ok((
        pieces_root,
        read_u32_be(body, 32)?,
        read_u32_be(body, 36)?,
        read_u32_be(body, 40)?,
        read_u32_be(body, 44)?,
    ))
}

/// Writes one length-prefixed BitTorrent peer-wire message.
pub async fn write_bt_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &BtMessage,
) -> Result<(), CollabError> {
    let payload = msg.encode_payload()?;
    let len = u32::try_from(payload.len())
        .map_err(|_| CollabError::Transport("bt message length overflow".to_owned()))?;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| CollabError::Io(format!("write bt msg len: {e}")))?;
    if !payload.is_empty() {
        writer
            .write_all(&payload)
            .await
            .map_err(|e| CollabError::Io(format!("write bt msg body: {e}")))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| CollabError::Io(format!("flush bt msg: {e}")))?;
    Ok(())
}

/// Reads one length-prefixed BitTorrent peer-wire message (enforcing `MAX_BT_MESSAGE_BYTES`).
pub async fn read_bt_message<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<BtMessage, CollabError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| CollabError::Io(format!("read bt msg len: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_BT_MESSAGE_BYTES {
        return Err(CollabError::Transport(format!(
            "incoming bt message length {len} exceeds {MAX_BT_MESSAGE_BYTES}"
        )));
    }
    if len == 0 {
        return Ok(BtMessage::KeepAlive);
    }
    let mut payload = Vec::with_capacity(len.min(BT_READ_CHUNK_BYTES));
    let mut chunk = [0u8; BT_STACK_CHUNK_BYTES];
    while payload.len() < len {
        let want = (len - payload.len()).min(chunk.len());
        let n = reader
            .read(&mut chunk[..want])
            .await
            .map_err(|e| CollabError::Io(format!("read bt msg body: {e}")))?;
        if n == 0 {
            return Err(CollabError::Io(
                "unexpected EOF reading bt msg body".to_owned(),
            ));
        }
        payload.extend_from_slice(&chunk[..n]);
    }
    BtMessage::decode_payload(&payload)
}

/// Privacy, SSRF, timeout, and upload-ratio configuration for `BtLeechClient`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtSessionConfig {
    pub private: bool,
    pub ssrf_policy: SsrfPolicy,
    pub allow_loopback_for_tests: bool,
    pub dht_enabled: bool,
    pub lsd_enabled: bool,
    pub pex_enabled: bool,
    pub udp_trackers_enabled: bool,
    pub seed_after: bool,
    pub public_inflight_upload_ratio_bps: u32,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
}

impl Default for BtSessionConfig {
    fn default() -> Self {
        Self {
            private: true,
            ssrf_policy: SsrfPolicy::InternetRelay,
            allow_loopback_for_tests: false,
            dht_enabled: false,
            lsd_enabled: false,
            pex_enabled: false,
            udp_trackers_enabled: false,
            seed_after: false,
            public_inflight_upload_ratio_bps: DEFAULT_PUBLIC_UPLOAD_RATIO_BPS,
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(15),
        }
    }
}

impl BtSessionConfig {
    /// Fails closed when private swarms attempt DHT/LSD/PEX/UDP trackers or when `AirgapLocal`
    /// dials remotely.
    pub fn validate(&self) -> Result<(), CollabError> {
        if self.private
            && (self.dht_enabled
                || self.lsd_enabled
                || self.pex_enabled
                || self.udp_trackers_enabled)
        {
            return Err(CollabError::PublicDhtDenied {
                tier: EgressTier::LanVpnMesh,
            });
        }
        if matches!(self.ssrf_policy, SsrfPolicy::AirgapLocal) && !self.allow_loopback_for_tests {
            return Err(CollabError::PublicDhtDenied {
                tier: EgressTier::AirgapLocal,
            });
        }
        Ok(())
    }
}

/// Validates a resolved peer or tracker socket IP against `config.ssrf_policy`.
pub fn validate_peer_addr(addr: SocketAddr, config: &BtSessionConfig) -> Result<(), CollabError> {
    if addr.port() == 0 {
        return Err(CollabError::Transport(format!(
            "rejected zero port on peer/tracker {addr}"
        )));
    }
    if config.allow_loopback_for_tests && addr.ip().is_loopback() {
        return Ok(());
    }
    check_ip_with_policy(addr.ip(), &config.ssrf_policy)
        .map_err(|e| CollabError::Transport(format!("SSRF blocked {addr}: {e}")))
}

/// Post-DNS IP-class-checked TCP dialer for `BEP 52` peers.
pub async fn connect_peer_checked(
    addr: SocketAddr,
    config: &BtSessionConfig,
) -> Result<TcpStream, CollabError> {
    validate_peer_addr(addr, config)?;
    let fut = TcpStream::connect(addr);
    tokio::time::timeout(config.connect_timeout, fut)
        .await
        .map_err(|_| CollabError::Transport(format!("peer connect timeout: {addr}")))?
        .map_err(|e| CollabError::Io(format!("peer connect {addr}: {e}")))
}

/// Rejects `udp://` trackers, validates HTTP/HTTPS scheme, resolves DNS, and checks every IP
/// against `config.ssrf_policy`. Returns `(sanitized_audit_url, validated_socket_addrs)`.
pub async fn validate_and_resolve_tracker(
    url: &str,
    config: &BtSessionConfig,
) -> Result<(String, Vec<SocketAddr>), CollabError> {
    if url.is_empty()
        || url.len() > MAX_TRACKER_URL_BYTES
        || !url.is_ascii()
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '#'))
    {
        return Err(CollabError::Transport(
            "invalid tracker URL chars or length".to_owned(),
        ));
    }
    let lower = url.to_ascii_lowercase();
    let (rest, default_port, is_udp) = if lower.starts_with("udp://") {
        if config.private || !config.udp_trackers_enabled {
            return Err(CollabError::Transport(
                "udp trackers disabled: socket-verified UDP tracker not enabled".to_owned(),
            ));
        }
        (&url[6..], None, true)
    } else if let Some(r) = url.strip_prefix("https://") {
        (r, Some(443u16), false)
    } else if let Some(r) = url.strip_prefix("http://") {
        (r, Some(80u16), false)
    } else {
        return Err(CollabError::Transport(
            "unsupported tracker scheme (expected http://, https://, or udp://)".to_owned(),
        ));
    };
    if matches!(config.ssrf_policy, SsrfPolicy::AirgapLocal) && !config.allow_loopback_for_tests {
        return Err(CollabError::PublicDhtDenied {
            tier: EgressTier::AirgapLocal,
        });
    }
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    if authority.contains('@') {
        return Err(CollabError::Transport(
            "embedded credentials rejected in tracker URL".to_owned(),
        ));
    }
    let (host, port) = if is_udp {
        parse_host_and_required_port(authority)?
    } else {
        parse_host_and_port(authority, default_port.unwrap_or(80))?
    };
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(config.connect_timeout, lookup_host((host, port)))
            .await
            .map_err(|_| {
                CollabError::Transport(format!("resolve tracker host '{host}' timed out"))
            })?
            .map_err(|e| CollabError::Io(format!("resolve tracker host '{host}': {e}")))?
            .collect();
    if addrs.is_empty() {
        return Err(CollabError::Transport(format!(
            "tracker host '{host}' resolved to zero addresses"
        )));
    }
    for addr in &addrs {
        validate_peer_addr(*addr, config)?;
    }
    Ok((sanitize_url_for_audit(url), addrs))
}

fn parse_tracker_port(p_str: &str) -> Result<u16, CollabError> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CollabError::Transport("invalid tracker port".to_owned()));
    }
    let port: u16 = p_str
        .parse()
        .map_err(|_| CollabError::Transport("invalid tracker port".to_owned()))?;
    if port == 0 {
        return Err(CollabError::Transport(
            "tracker port must be non-zero".to_owned(),
        ));
    }
    Ok(port)
}

fn parse_host_and_required_port(host_port: &str) -> Result<(&str, u16), CollabError> {
    if host_port.is_empty() {
        return Err(CollabError::Transport("empty tracker host".to_owned()));
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let (ip_str, rest) = after_open
            .split_once(']')
            .ok_or_else(|| CollabError::Transport("unclosed IPv6 bracket in tracker".to_owned()))?;
        if ip_str.is_empty() {
            return Err(CollabError::Transport("empty IPv6 tracker host".to_owned()));
        }
        let Some(p_str) = rest.strip_prefix(':') else {
            return Err(CollabError::Transport(
                "udp tracker URL requires explicit port".to_owned(),
            ));
        };
        let port = parse_tracker_port(p_str)?;
        return Ok((ip_str, port));
    }
    let Some((h, p_str)) = host_port.rsplit_once(':') else {
        return Err(CollabError::Transport(
            "udp tracker URL requires explicit port".to_owned(),
        ));
    };
    if h.is_empty() {
        return Err(CollabError::Transport("empty tracker host".to_owned()));
    }
    let port = parse_tracker_port(p_str)?;
    Ok((h, port))
}

fn parse_host_and_port(host_port: &str, default_port: u16) -> Result<(&str, u16), CollabError> {
    if host_port.is_empty() {
        return Err(CollabError::Transport("empty tracker host".to_owned()));
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let (ip_str, rest) = after_open
            .split_once(']')
            .ok_or_else(|| CollabError::Transport("unclosed IPv6 bracket in tracker".to_owned()))?;
        if ip_str.is_empty() {
            return Err(CollabError::Transport("empty IPv6 tracker host".to_owned()));
        }
        let port = if let Some(p_str) = rest.strip_prefix(':') {
            parse_tracker_port(p_str)?
        } else if rest.is_empty() {
            default_port
        } else {
            return Err(CollabError::Transport(
                "malformed tracker IPv6 authority".to_owned(),
            ));
        };
        return Ok((ip_str, port));
    }
    if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if h.is_empty() {
            return Err(CollabError::Transport("empty tracker host".to_owned()));
        }
        let port = parse_tracker_port(p_str)?;
        return Ok((h, port));
    }
    Ok((host_port, default_port))
}

fn sanitize_failure_reason(bytes: &[u8]) -> String {
    let lossy = String::from_utf8_lossy(bytes);
    let cleaned: String = lossy
        .chars()
        .filter(|c| c.is_ascii() && !c.is_control())
        .collect();
    if cleaned.len() <= MAX_TRACKER_FAILURE_REASON_BYTES {
        return cleaned;
    }
    let mut end = MAX_TRACKER_FAILURE_REASON_BYTES;
    while !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_owned()
}

/// Parses a bencoded HTTP tracker announce response (`peers` compact IPv4 + `peers6` compact IPv6).
pub fn parse_compact_tracker_peers(bencoded_body: &[u8]) -> Result<Vec<SocketAddr>, CollabError> {
    let BencodeValue::Dict(dict) = decode_bencode(bencoded_body)? else {
        return Err(CollabError::Transport(
            "tracker response must be a bencoded dict".to_owned(),
        ));
    };
    if let Some(BencodeValue::Bytes(reason)) = dict.get(b"failure reason".as_slice()) {
        return Err(CollabError::Transport(format!(
            "tracker failure: {}",
            sanitize_failure_reason(reason)
        )));
    }
    let mut out = Vec::new();
    if let Some(BencodeValue::Bytes(raw_v4)) = dict.get(b"peers".as_slice()) {
        if !raw_v4.len().is_multiple_of(6) {
            return Err(CollabError::Transport(
                "compact IPv4 peers length is not a multiple of 6".to_owned(),
            ));
        }
        if raw_v4.len() / 6 > MAX_TRACKER_PEERS {
            return Err(CollabError::Transport(format!(
                "tracker peer count exceeds {MAX_TRACKER_PEERS}"
            )));
        }
        for chunk in raw_v4.as_chunks::<6>().0 {
            let ip = IpAddr::V4(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
            let port = u16::from_be_bytes([chunk[4], chunk[5]]);
            out.push(SocketAddr::new(ip, port));
        }
    }
    if let Some(BencodeValue::Bytes(raw_v6)) = dict.get(b"peers6".as_slice()) {
        if !raw_v6.len().is_multiple_of(18) {
            return Err(CollabError::Transport(
                "compact IPv6 peers6 length is not a multiple of 18".to_owned(),
            ));
        }
        if out.len().saturating_add(raw_v6.len() / 18) > MAX_TRACKER_PEERS {
            return Err(CollabError::Transport(format!(
                "tracker peer count exceeds {MAX_TRACKER_PEERS}"
            )));
        }
        for chunk in raw_v6.as_chunks::<18>().0 {
            let octets: [u8; 16] = chunk[..16]
                .try_into()
                .map_err(|_| CollabError::Transport("invalid IPv6 peer entry".to_owned()))?;
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([chunk[16], chunk[17]]);
            out.push(SocketAddr::new(ip, port));
        }
    }
    Ok(out)
}

/// Maximum accepted HTTP tracker response size (`256 KiB`).
pub const MAX_TRACKER_RESPONSE_BYTES: usize = 256 * 1024;

/// Sanitized outcome returned by [`announce_http_tracker_checked`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerAnnounceOutcome {
    pub sanitized_url: String,
    pub peers: Vec<SocketAddr>,
    pub ssrf_peers_blocked: u64,
}

fn percent_encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, CollabError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut chunks = 0usize;
    loop {
        chunks = chunks.saturating_add(1);
        if chunks > MAX_TRACKER_CHUNKS {
            return Err(CollabError::Transport(
                "chunked tracker body exceeded chunk limit".to_owned(),
            ));
        }
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(CollabError::Transport(
                "truncated chunk size in tracker response".to_owned(),
            ));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| CollabError::Transport("non-UTF-8 chunk size".to_owned()))?;
        let hex_part = size_line.split(';').next().unwrap_or(size_line).trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CollabError::Transport("invalid hex chunk size".to_owned()));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| CollabError::Transport("invalid hex chunk size".to_owned()))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            let tail = &raw[pos..];
            if !tail.starts_with(b"\r\n") && !tail.windows(4).any(|w| w == b"\r\n\r\n") {
                return Err(CollabError::Transport(
                    "missing terminator after final chunk".to_owned(),
                ));
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_TRACKER_RESPONSE_BYTES {
            return Err(CollabError::Transport(
                "chunked tracker body exceeds 256 KiB limit".to_owned(),
            ));
        }
        if pos.saturating_add(chunk_len + 2) > raw.len() {
            return Err(CollabError::Transport(
                "truncated chunk payload in tracker response".to_owned(),
            ));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        if &raw[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(CollabError::Transport(
                "missing CRLF after chunk payload".to_owned(),
            ));
        }
        pos += chunk_len + 2;
    }
    Ok(out)
}

/// Announces to an `http://` BitTorrent tracker after post-DNS SSRF verification, rejects
/// `udp://`, `https://` (must route via `srx-proxy`), redirects (`3xx`), and oversized bodies,
/// and filters every returned peer IP through [`validate_peer_addr`].
pub async fn announce_http_tracker_checked(
    url: &str,
    btmh_sha256: [u8; 32],
    peer_id: [u8; 20],
    port: u16,
    left: u64,
    config: &BtSessionConfig,
) -> Result<TrackerAnnounceOutcome, CollabError> {
    let (sanitized_url, addrs) = validate_and_resolve_tracker(url, config).await?;
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(CollabError::Transport(
            "https trackers must route via srx-proxy egress".to_owned(),
        ));
    };
    let (authority, path_and_query_owned);
    if let Some(idx) = rest.find(['/', '?']) {
        authority = &rest[..idx];
        let tail = &rest[idx..];
        path_and_query_owned = if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_owned()
        };
    } else {
        authority = rest;
        path_and_query_owned = "/".to_owned();
    }
    let host_header = authority;
    let sep = if path_and_query_owned.contains('?') {
        '&'
    } else {
        '?'
    };
    let info_hash_enc = percent_encode_bytes(&btmh_sha256[..20]);
    let peer_id_enc = percent_encode_bytes(&peer_id);
    let request_target = format!(
        "{path_and_query_owned}{sep}info_hash={info_hash_enc}&peer_id={peer_id_enc}&port={port}&uploaded=0&downloaded=0&left={left}&compact=1&event=started"
    );

    let mut last_err: Option<CollabError> = None;
    let mut response_raw: Option<Vec<u8>> = None;
    for addr in addrs {
        let Ok(mut stream) = connect_peer_checked(addr, config).await else {
            last_err = Some(CollabError::Transport(format!(
                "failed to connect to tracker {addr}"
            )));
            continue;
        };
        let req_bytes = format!(
            "GET {request_target} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Sharbh-srx-blob/0.0.1\r\nConnection: close\r\n\r\n"
        );
        let write_res = tokio::time::timeout(config.io_timeout, async {
            stream.write_all(req_bytes.as_bytes()).await?;
            stream.flush().await
        })
        .await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                last_err = Some(CollabError::Io("write tracker HTTP request".to_owned()));
                continue;
            }
            Err(_) => {
                last_err = Some(CollabError::Transport(
                    "tracker HTTP request write timed out".to_owned(),
                ));
                continue;
            }
        }
        let mut buf = Vec::new();
        let read_res = tokio::time::timeout(
            config.io_timeout,
            stream
                .take((MAX_TRACKER_RESPONSE_BYTES as u64).saturating_add(1))
                .read_to_end(&mut buf),
        )
        .await;
        match read_res {
            Ok(Ok(_)) => {
                if buf.len() > MAX_TRACKER_RESPONSE_BYTES {
                    return Err(CollabError::Transport(
                        "tracker response exceeds 256 KiB limit".to_owned(),
                    ));
                }
                response_raw = Some(buf);
                break;
            }
            Ok(Err(e)) => {
                last_err = Some(CollabError::Io(format!("read tracker HTTP response: {e}")));
            }
            Err(_) => {
                last_err = Some(CollabError::Transport(
                    "tracker HTTP response timed out".to_owned(),
                ));
            }
        }
    }

    let raw = response_raw.ok_or_else(|| {
        last_err.unwrap_or_else(|| CollabError::Transport("tracker unreachable".to_owned()))
    })?;
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(CollabError::Transport(
            "malformed HTTP tracker response (missing header terminator)".to_owned(),
        ));
    };
    let head = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| CollabError::Transport("non-UTF-8 tracker HTTP headers".to_owned()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| CollabError::Transport("empty tracker HTTP status line".to_owned()))?;
    if !status_line.starts_with("HTTP/1.0 ") && !status_line.starts_with("HTTP/1.1 ") {
        return Err(CollabError::Transport(
            "malformed tracker HTTP status version".to_owned(),
        ));
    }
    let status_tok = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| CollabError::Transport("malformed tracker HTTP status code".to_owned()))?;
    if status_tok.len() != 3 || !status_tok.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CollabError::Transport(
            "malformed tracker HTTP status code".to_owned(),
        ));
    }
    let status_code: u16 = status_tok
        .parse()
        .map_err(|_| CollabError::Transport("malformed tracker HTTP status code".to_owned()))?;
    if (300..400).contains(&status_code) {
        return Err(CollabError::Transport(
            "tracker redirects rejected for SSRF safety".to_owned(),
        ));
    }
    if status_code != 200 {
        return Err(CollabError::Transport(format!(
            "tracker returned HTTP status {status_code}"
        )));
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut header_count = 0usize;
    for line in lines {
        header_count = header_count.saturating_add(1);
        if header_count > MAX_TRACKER_HEADER_LINES {
            return Err(CollabError::Transport(
                "tracker response exceeded header line limit".to_owned(),
            ));
        }
        if line.contains(['\r', '\n']) {
            return Err(CollabError::Transport(
                "bare CR or LF inside tracker HTTP header".to_owned(),
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(CollabError::Transport(
                "malformed tracker HTTP header line".to_owned(),
            ));
        };
        if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(CollabError::Transport(
                "invalid tracker HTTP header name".to_owned(),
            ));
        }
        let key = k;
        let val = v.trim();
        if key.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked {
                return Err(CollabError::Transport(
                    "duplicate tracker transfer-encoding header".to_owned(),
                ));
            }
            let val_lower = val.to_ascii_lowercase();
            if val_lower != "chunked" {
                return Err(CollabError::Transport(
                    "unsupported tracker transfer-encoding".to_owned(),
                ));
            }
            is_chunked = true;
        } else if key.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CollabError::Transport(
                    "invalid tracker content-length header".to_owned(),
                ));
            }
            let cl: usize = val.parse().map_err(|_| {
                CollabError::Transport("invalid tracker content-length header".to_owned())
            })?;
            if cl > MAX_TRACKER_RESPONSE_BYTES {
                return Err(CollabError::Transport(
                    "tracker content-length exceeds 256 KiB limit".to_owned(),
                ));
            }
            if let Some(prev) = content_length
                && prev != cl
            {
                return Err(CollabError::Transport(
                    "conflicting tracker content-length headers".to_owned(),
                ));
            }
            content_length = Some(cl);
        }
    }
    if is_chunked && content_length.is_some() {
        return Err(CollabError::Transport(
            "ambiguous tracker framing (both transfer-encoding and content-length)".to_owned(),
        ));
    }

    let body_slice = &raw[hdr_end + 4..];
    let body_owned;
    let body: &[u8] = if is_chunked {
        body_owned = decode_chunked_body(body_slice)?;
        &body_owned
    } else {
        if let Some(cl) = content_length
            && body_slice.len() != cl
        {
            return Err(CollabError::Transport(
                "tracker body length does not match content-length".to_owned(),
            ));
        }
        body_slice
    };

    let candidate_peers = parse_compact_tracker_peers(body)?;
    let mut peers = Vec::with_capacity(candidate_peers.len());
    let mut ssrf_peers_blocked = 0u64;
    for peer in candidate_peers {
        if validate_peer_addr(peer, config).is_ok() {
            peers.push(peer);
        } else {
            ssrf_peers_blocked = ssrf_peers_blocked.saturating_add(1);
        }
    }

    Ok(TrackerAnnounceOutcome {
        sanitized_url,
        peers,
        ssrf_peers_blocked,
    })
}

/// Encodes a 16-byte `BEP 15` UDP tracker connect request.
pub fn encode_udp_connect_request(transaction_id: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&BEP15_PROTOCOL_ID.to_be_bytes());
    out[8..12].copy_from_slice(&BEP15_ACTION_CONNECT.to_be_bytes());
    out[12..16].copy_from_slice(&transaction_id.to_be_bytes());
    out
}

/// Decodes a `BEP 15` UDP tracker connect response, verifying action and transaction ID.
pub fn decode_udp_connect_response(buf: &[u8], expected_tx_id: u32) -> Result<u64, CollabError> {
    if buf.len() < 8 {
        return Err(CollabError::Transport(
            "truncated BEP 15 connect response".to_owned(),
        ));
    }
    let action = read_u32_be(buf, 0)?;
    let tx_id = read_u32_be(buf, 4)?;
    if tx_id != expected_tx_id {
        return Err(CollabError::Transport(
            "BEP 15 connect response transaction_id mismatch".to_owned(),
        ));
    }
    if action == BEP15_ACTION_ERROR {
        return Err(CollabError::Transport(format!(
            "udp tracker failure: {}",
            sanitize_failure_reason(&buf[8..])
        )));
    }
    if action != BEP15_ACTION_CONNECT || buf.len() < 16 {
        return Err(CollabError::Transport(
            "invalid BEP 15 connect response action or length".to_owned(),
        ));
    }
    let mut cid = [0u8; 8];
    cid.copy_from_slice(&buf[8..16]);
    Ok(u64::from_be_bytes(cid))
}

/// Encodes a 98-byte `BEP 15` UDP tracker announce request (`event=started`, `num_want=-1`).
pub fn encode_udp_announce_request(
    connection_id: u64,
    transaction_id: u32,
    info_hash_v2_trunc: [u8; 20],
    peer_id: [u8; 20],
    left: u64,
    port: u16,
    key: u32,
) -> [u8; 98] {
    let mut out = [0u8; 98];
    out[0..8].copy_from_slice(&connection_id.to_be_bytes());
    out[8..12].copy_from_slice(&BEP15_ACTION_ANNOUNCE.to_be_bytes());
    out[12..16].copy_from_slice(&transaction_id.to_be_bytes());
    out[16..36].copy_from_slice(&info_hash_v2_trunc);
    out[36..56].copy_from_slice(&peer_id);
    // downloaded (56..64) = 0
    out[64..72].copy_from_slice(&left.to_be_bytes());
    // uploaded (72..80) = 0
    out[80..84].copy_from_slice(&BEP15_EVENT_STARTED.to_be_bytes());
    // ip address (84..88) = 0 (default)
    out[88..92].copy_from_slice(&key.to_be_bytes());
    out[92..96].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // num_want = -1
    out[96..98].copy_from_slice(&port.to_be_bytes());
    out
}

/// Decodes a `BEP 15` UDP tracker announce response into raw candidate peer addresses.
pub fn decode_udp_announce_response(
    buf: &[u8],
    expected_tx_id: u32,
    is_ipv6: bool,
) -> Result<Vec<SocketAddr>, CollabError> {
    if buf.len() < 8 {
        return Err(CollabError::Transport(
            "truncated BEP 15 announce response".to_owned(),
        ));
    }
    let action = read_u32_be(buf, 0)?;
    let tx_id = read_u32_be(buf, 4)?;
    if tx_id != expected_tx_id {
        return Err(CollabError::Transport(
            "BEP 15 announce response transaction_id mismatch".to_owned(),
        ));
    }
    if action == BEP15_ACTION_ERROR {
        return Err(CollabError::Transport(format!(
            "udp tracker failure: {}",
            sanitize_failure_reason(&buf[8..])
        )));
    }
    if action != BEP15_ACTION_ANNOUNCE || buf.len() < 20 {
        return Err(CollabError::Transport(
            "invalid BEP 15 announce response action or length".to_owned(),
        ));
    }
    let peer_bytes = &buf[20..];
    if is_ipv6 {
        if !peer_bytes.len().is_multiple_of(18) {
            return Err(CollabError::Transport(
                "BEP 15 IPv6 peer list length is not a multiple of 18".to_owned(),
            ));
        }
        if peer_bytes.len() / 18 > MAX_TRACKER_PEERS {
            return Err(CollabError::Transport(format!(
                "tracker peer count exceeds {MAX_TRACKER_PEERS}"
            )));
        }
        let mut out = Vec::with_capacity(peer_bytes.len() / 18);
        for chunk in peer_bytes.as_chunks::<18>().0 {
            let octets: [u8; 16] = chunk[..16]
                .try_into()
                .map_err(|_| CollabError::Transport("invalid IPv6 peer entry".to_owned()))?;
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([chunk[16], chunk[17]]);
            out.push(SocketAddr::new(ip, port));
        }
        Ok(out)
    } else {
        if !peer_bytes.len().is_multiple_of(6) {
            return Err(CollabError::Transport(
                "BEP 15 IPv4 peer list length is not a multiple of 6".to_owned(),
            ));
        }
        if peer_bytes.len() / 6 > MAX_TRACKER_PEERS {
            return Err(CollabError::Transport(format!(
                "tracker peer count exceeds {MAX_TRACKER_PEERS}"
            )));
        }
        let mut out = Vec::with_capacity(peer_bytes.len() / 6);
        for chunk in peer_bytes.as_chunks::<6>().0 {
            let ip = IpAddr::V4(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
            let port = u16::from_be_bytes([chunk[4], chunk[5]]);
            out.push(SocketAddr::new(ip, port));
        }
        Ok(out)
    }
}

/// Announces to a `udp://` `BEP 15` BitTorrent tracker through a connected, post-DNS
/// SSRF-checked UDP socket, rejecting private swarms, `AirgapLocal`, and un-opted-in configs.
pub async fn announce_udp_tracker_checked(
    url: &str,
    btmh_sha256: [u8; 32],
    peer_id: [u8; 20],
    port: u16,
    left: u64,
    config: &BtSessionConfig,
) -> Result<TrackerAnnounceOutcome, CollabError> {
    config.validate()?;
    if config.private || !config.udp_trackers_enabled {
        return Err(CollabError::Transport(
            "udp trackers disabled: socket-verified UDP tracker not enabled".to_owned(),
        ));
    }
    if !url.to_ascii_lowercase().starts_with("udp://") {
        return Err(CollabError::Transport(
            "expected udp:// scheme for BEP 15 tracker announce".to_owned(),
        ));
    }
    let (sanitized_url, addrs) = validate_and_resolve_tracker(url, config).await?;
    let mut info_hash_trunc = [0u8; 20];
    info_hash_trunc.copy_from_slice(&btmh_sha256[..20]);

    let mut last_err: Option<CollabError> = None;
    for addr in addrs {
        if let Err(e) = validate_peer_addr(addr, config) {
            last_err = Some(e);
            continue;
        }
        let bind_addr = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            last_err = Some(CollabError::Io("bind ephemeral UDP socket".to_owned()));
            continue;
        };
        if sock.connect(addr).await.is_err() {
            last_err = Some(CollabError::Io(format!("connect UDP tracker {addr}")));
            continue;
        }

        let r1 = *Uuid::now_v7().as_bytes();
        let r2 = *Uuid::now_v7().as_bytes();
        let tx_connect = u32::from_be_bytes([r1[12], r1[13], r1[14], r1[15]]);
        let tx_announce = u32::from_be_bytes([r2[12], r2[13], r2[14], r2[15]]);
        let key = u32::from_be_bytes([r2[8], r2[9], r2[10], r2[11]]);

        let connect_pkt = encode_udp_connect_request(tx_connect);
        if !matches!(
            tokio::time::timeout(config.io_timeout, sock.send(&connect_pkt)).await,
            Ok(Ok(16))
        ) {
            last_err = Some(CollabError::Transport(format!(
                "UDP tracker connect send failed: {addr}"
            )));
            continue;
        }

        let mut recv_buf = vec![0u8; MAX_UDP_TRACKER_PACKET_BYTES];
        let connect_len =
            match tokio::time::timeout(config.io_timeout, sock.recv(&mut recv_buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    last_err = Some(CollabError::Io(format!("UDP tracker connect recv: {e}")));
                    continue;
                }
                Err(_) => {
                    last_err = Some(CollabError::Transport(format!(
                        "UDP tracker connect timed out: {addr}"
                    )));
                    continue;
                }
            };
        let connection_id = match decode_udp_connect_response(&recv_buf[..connect_len], tx_connect)
        {
            Ok(cid) => cid,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        let announce_pkt = encode_udp_announce_request(
            connection_id,
            tx_announce,
            info_hash_trunc,
            peer_id,
            left,
            port,
            key,
        );
        if !matches!(
            tokio::time::timeout(config.io_timeout, sock.send(&announce_pkt)).await,
            Ok(Ok(98))
        ) {
            last_err = Some(CollabError::Transport(format!(
                "UDP tracker announce send failed: {addr}"
            )));
            continue;
        }

        let announce_len =
            match tokio::time::timeout(config.io_timeout, sock.recv(&mut recv_buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => {
                    last_err = Some(CollabError::Io(format!("UDP tracker announce recv: {e}")));
                    continue;
                }
                Err(_) => {
                    last_err = Some(CollabError::Transport(format!(
                        "UDP tracker announce timed out: {addr}"
                    )));
                    continue;
                }
            };
        let candidate_peers = match decode_udp_announce_response(
            &recv_buf[..announce_len],
            tx_announce,
            addr.is_ipv6(),
        ) {
            Ok(list) => list,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        let mut peers = Vec::with_capacity(candidate_peers.len());
        let mut ssrf_peers_blocked = 0u64;
        for peer in candidate_peers {
            if validate_peer_addr(peer, config).is_ok() {
                if !peers.contains(&peer) {
                    peers.push(peer);
                }
            } else {
                ssrf_peers_blocked = ssrf_peers_blocked.saturating_add(1);
            }
        }
        return Ok(TrackerAnnounceOutcome {
            sanitized_url,
            peers,
            ssrf_peers_blocked,
        });
    }

    Err(last_err.unwrap_or_else(|| CollabError::Transport("udp tracker unreachable".to_owned())))
}

/// Unified SSRF-checked tracker announce dispatcher routing `http://` to
/// [`announce_http_tracker_checked`] and `udp://` to [`announce_udp_tracker_checked`].
pub async fn announce_tracker_checked(
    url: &str,
    btmh_sha256: [u8; 32],
    peer_id: [u8; 20],
    port: u16,
    left: u64,
    config: &BtSessionConfig,
) -> Result<TrackerAnnounceOutcome, CollabError> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("http://") {
        announce_http_tracker_checked(url, btmh_sha256, peer_id, port, left, config).await
    } else if lower.starts_with("udp://") {
        announce_udp_tracker_checked(url, btmh_sha256, peer_id, port, left, config).await
    } else if lower.starts_with("https://") {
        Err(CollabError::Transport(
            "https trackers must route via srx-proxy egress".to_owned(),
        ))
    } else {
        Err(CollabError::Transport(
            "unsupported tracker scheme (expected http://, https://, or udp://)".to_owned(),
        ))
    }
}

/// Computes the `BEP 52` `base_layer` index (`log2(piece_length / 16 KiB)`).
pub fn bep52_piece_layer_index(piece_length: u32) -> Result<u32, CollabError> {
    if !(MIN_BLOB_PIECE_LENGTH..=MAX_BLOB_PIECE_LENGTH).contains(&piece_length)
        || !piece_length.is_power_of_two()
    {
        return Err(CollabError::Transport(format!(
            "BEP 52 piece_length {piece_length} must be a power of two in 16 KiB..=16 MiB"
        )));
    }
    Ok((piece_length / BEP52_BLOCK_BYTES as u32).trailing_zeros())
}

/// Verifies a `BEP 52` piece-hash layer against `pieces_root` in constant time.
pub fn verify_bep52_piece_layer(
    pieces_root: [u8; 32],
    piece_hashes: &[[u8; 32]],
    expected_count: usize,
    piece_length: u32,
) -> Result<(), CollabError> {
    if piece_hashes.len() != expected_count {
        return Err(CollabError::Transport(format!(
            "piece hash count mismatch: expected {expected_count}, got {}",
            piece_hashes.len()
        )));
    }
    if expected_count == 0 {
        if bool::from(pieces_root.ct_eq(&[0u8; 32])) {
            return Ok(());
        }
        return Err(CollabError::Transport(
            "empty BEP 52 payload must carry zero pieces_root".to_owned(),
        ));
    }
    let actual =
        compute_bep52_merkle_root_from_pieces(piece_hashes, &bep52_piece_pad(piece_length));
    if bool::from(actual.ct_eq(&pieces_root)) {
        Ok(())
    } else {
        Err(CollabError::Transport(
            "BEP 52 piece layer Merkle root does not match btmh_sha256".to_owned(),
        ))
    }
}

/// Outcome returned by [`fetch_bep52_piece_layer_from_peers`] and
/// [`fetch_bep52_piece_layer_chunked_from_peers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PieceLayerFetchOutcome {
    pub piece_hashes: Vec<[u8; 32]>,
    pub ssrf_blocks: u64,
    pub byzantine_hash_drops: u64,
}

/// Computes the `BEP 52` `HashRequest` `proof_layers` value and the uncle hash count for one
/// power-of-two chunk of `length` piece hashes inside a padded piece layer of `tree_leaves`.
///
/// `BEP 52` counts proof layers from the layer above the base layer up to the root. A client
/// requests `log2(tree_leaves) - 1` layers to reach `pieces_root`. The reply omits the first
/// `log2(length) - 1` layers because the chunk already covers them. The omitted layers still
/// count toward `proof_layers`, so the reply carries `proof_layers - (log2(length) - 1)` uncle
/// hashes.
pub fn bep52_hash_request_proof_layers(
    tree_leaves: usize,
    length: usize,
) -> Result<(u32, usize), CollabError> {
    if tree_leaves < 2 || !tree_leaves.is_power_of_two() {
        return Err(CollabError::Transport(
            "BEP 52 tree width must be a power of two of at least 2".to_owned(),
        ));
    }
    if length < 2 || !length.is_power_of_two() || length > tree_leaves {
        return Err(CollabError::Transport(format!(
            "BEP 52 length {length} must be a power of two in 2..={tree_leaves}"
        )));
    }
    let proof_layers = tree_leaves.trailing_zeros() - 1;
    let omitted_layers = length.trailing_zeros() - 1;
    Ok((proof_layers, (proof_layers - omitted_layers) as usize))
}

/// Builds the `BEP 52` uncle hash list for a power-of-two chunk within `piece_hashes`. The list
/// holds one uncle per layer from the chunk root up to `pieces_root`, which is
/// `log2(tree_leaves) - log2(chunk_len)` hashes, as [`bep52_hash_request_proof_layers`] counts.
/// [`bep52_piece_pad`] for `piece_length` fills the piece layer to `tree_leaves`.
pub fn build_bep52_merkle_proof(
    piece_hashes: &[[u8; 32]],
    chunk_index: usize,
    chunk_len: usize,
    piece_length: u32,
) -> Result<Vec<[u8; 32]>, CollabError> {
    if piece_hashes.is_empty() {
        return Err(CollabError::Transport(
            "cannot build BEP 52 proof for empty piece layer".to_owned(),
        ));
    }
    if chunk_len == 0 || !chunk_len.is_power_of_two() {
        return Err(CollabError::Transport(
            "BEP 52 chunk_len must be a power of two".to_owned(),
        ));
    }
    if !chunk_index.is_multiple_of(chunk_len) || chunk_index >= piece_hashes.len() {
        return Err(CollabError::Transport(
            "BEP 52 chunk_index misaligned or out of bounds".to_owned(),
        ));
    }
    let tree_leaves = piece_hashes
        .len()
        .checked_next_power_of_two()
        .ok_or_else(|| CollabError::Transport("BEP 52 tree size overflow".to_owned()))?;
    if chunk_len > tree_leaves {
        return Err(CollabError::Transport(
            "BEP 52 chunk_len exceeds padded tree width".to_owned(),
        ));
    }

    let mut level = piece_hashes.to_vec();
    level.resize(tree_leaves, bep52_piece_pad(piece_length));
    let target_len = tree_leaves / chunk_len;
    while level.len() > target_len {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(bep52_sha256_pair(&pair[0], &pair[1]));
        }
        level = next;
    }

    let mut proof = Vec::with_capacity(target_len.trailing_zeros() as usize);
    let mut node_idx = chunk_index / chunk_len;
    while level.len() > 1 {
        let sibling_idx = node_idx ^ 1;
        proof.push(level[sibling_idx]);
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(bep52_sha256_pair(&pair[0], &pair[1]));
        }
        level = next;
        node_idx /= 2;
    }
    Ok(proof)
}

/// Verifies one chunk of `BEP 52` piece-layer hashes and its uncle path against `pieces_root`
/// in constant time. `proof_hashes` holds `log2(tree_leaves) - log2(chunk_len)` uncles, the
/// `proof_layers` count minus the `log2(chunk_len) - 1` omitted layers. Each chunk hash after
/// the last piece must equal [`bep52_piece_pad`] for `piece_length`.
pub fn verify_bep52_hash_chunk_proof(
    pieces_root: [u8; 32],
    piece_count: usize,
    chunk_index: usize,
    chunk_len: usize,
    chunk_hashes: &[[u8; 32]],
    proof_hashes: &[[u8; 32]],
    piece_length: u32,
) -> Result<(), CollabError> {
    if piece_count < 2 {
        return Err(CollabError::Transport(
            "chunk proof verification requires at least 2 pieces".to_owned(),
        ));
    }
    if chunk_len == 0 || !chunk_len.is_power_of_two() {
        return Err(CollabError::Transport(
            "BEP 52 chunk_len must be a power of two".to_owned(),
        ));
    }
    if !chunk_index.is_multiple_of(chunk_len) || chunk_index >= piece_count {
        return Err(CollabError::Transport(
            "BEP 52 chunk_index misaligned or out of bounds".to_owned(),
        ));
    }
    if chunk_hashes.len() != chunk_len {
        return Err(CollabError::Transport(format!(
            "BEP 52 chunk hash count mismatch: expected {chunk_len}, got {}",
            chunk_hashes.len()
        )));
    }
    let tree_leaves = piece_count
        .checked_next_power_of_two()
        .ok_or_else(|| CollabError::Transport("BEP 52 tree size overflow".to_owned()))?;
    if chunk_len > tree_leaves {
        return Err(CollabError::Transport(
            "BEP 52 chunk_len exceeds padded tree width".to_owned(),
        ));
    }
    let expected_proof = (tree_leaves.trailing_zeros() - chunk_len.trailing_zeros()) as usize;
    if proof_hashes.len() != expected_proof {
        return Err(CollabError::Transport(format!(
            "BEP 52 proof length mismatch: expected {expected_proof}, got {}",
            proof_hashes.len()
        )));
    }
    let pad = bep52_piece_pad(piece_length);
    for (i, hash) in chunk_hashes.iter().enumerate() {
        if chunk_index.saturating_add(i) >= piece_count && !bool::from(hash.ct_eq(&pad)) {
            return Err(CollabError::Transport(
                "BEP 52 trailing padding hash must be the zero-subtree root".to_owned(),
            ));
        }
    }
    let mut cur = compute_bep52_merkle_root_from_pieces(chunk_hashes, &pad);
    let mut node_idx = chunk_index / chunk_len;
    for uncle in proof_hashes {
        cur = if node_idx.is_multiple_of(2) {
            bep52_sha256_pair(&cur, uncle)
        } else {
            bep52_sha256_pair(uncle, &cur)
        };
        node_idx /= 2;
    }
    if bool::from(cur.ct_eq(&pieces_root)) {
        Ok(())
    } else {
        Err(CollabError::Transport(
            "BEP 52 chunk proof does not match pieces_root".to_owned(),
        ))
    }
}

/// Fetches and Merkle-verifies a `BEP 52` piece-hash layer in bounded chunks (`<= max_chunk_len`)
/// using `HashRequest` / `Hashes` with `proof_layers` uncle proofs.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_bep52_piece_layer_chunked_from_peers(
    info_hash_v2: [u8; 32],
    pieces_root: [u8; 32],
    total_bytes: u64,
    piece_length: u32,
    peers: &[SocketAddr],
    max_chunk_len: usize,
    config: &BtSessionConfig,
) -> Result<PieceLayerFetchOutcome, CollabError> {
    config.validate()?;
    let base_layer = bep52_piece_layer_index(piece_length)?;
    if !(2..=BEP52_MAX_HASH_REQUEST_LEN).contains(&max_chunk_len)
        || !max_chunk_len.is_power_of_two()
    {
        return Err(CollabError::Transport(format!(
            "max_chunk_len {max_chunk_len} must be a power of two in 2..={BEP52_MAX_HASH_REQUEST_LEN}"
        )));
    }
    if total_bytes == 0 {
        return Ok(PieceLayerFetchOutcome {
            piece_hashes: Vec::new(),
            ssrf_blocks: 0,
            byzantine_hash_drops: 0,
        });
    }
    let piece_count_u64 = total_bytes.div_ceil(u64::from(piece_length));
    if piece_count_u64 > u64::from(MAX_BLOB_PIECE_COUNT) {
        return Err(CollabError::Transport(format!(
            "BEP 52 piece count {piece_count_u64} exceeds {MAX_BLOB_PIECE_COUNT}"
        )));
    }
    let piece_count = usize::try_from(piece_count_u64)
        .ok()
        .filter(|&c| u32::try_from(c).is_ok())
        .ok_or_else(|| {
            CollabError::Transport("BEP 52 piece count exceeds u32 bounds".to_owned())
        })?;
    if piece_count == 1 {
        return Ok(PieceLayerFetchOutcome {
            piece_hashes: vec![pieces_root],
            ssrf_blocks: 0,
            byzantine_hash_drops: 0,
        });
    }

    let tree_leaves = piece_count
        .checked_next_power_of_two()
        .ok_or_else(|| CollabError::Transport("BEP 52 HashRequest length overflow".to_owned()))?;
    let chunk_len = tree_leaves.min(max_chunk_len);
    let chunk_len_u32 = u32::try_from(chunk_len)
        .map_err(|_| CollabError::Transport("BEP 52 chunk_len exceeds u32".to_owned()))?;
    let (proof_layers, uncle_count) = bep52_hash_request_proof_layers(tree_leaves, chunk_len)?;
    let expected_hashes_len = chunk_len
        .checked_add(uncle_count)
        .ok_or_else(|| CollabError::Transport("BEP 52 Hashes count overflow".to_owned()))?;
    if 49usize.saturating_add(expected_hashes_len.saturating_mul(32)) > MAX_BT_MESSAGE_BYTES {
        return Err(CollabError::Transport(
            "BEP 52 HashRequest response exceeds frame cap".to_owned(),
        ));
    }

    let mut remaining_chunks: BTreeSet<usize> = (0..piece_count).step_by(chunk_len).collect();
    let mut assembled = vec![[0u8; 32]; piece_count];
    let mut ssrf_blocks = 0u64;
    let mut byzantine_hash_drops = 0u64;
    let mut peer_id = [0u8; 20];
    peer_id[..8].copy_from_slice(b"-SRX001-");

    for &peer_addr in peers {
        if remaining_chunks.is_empty() {
            break;
        }
        if validate_peer_addr(peer_addr, config).is_err() {
            ssrf_blocks = ssrf_blocks.saturating_add(1);
            continue;
        }
        let Ok(mut stream) = connect_peer_checked(peer_addr, config).await else {
            continue;
        };

        let hs = BtHandshake::new_v2(info_hash_v2, peer_id);
        if !matches!(
            tokio::time::timeout(config.io_timeout, stream.write_all(&hs.encode())).await,
            Ok(Ok(()))
        ) {
            let _ = stream.shutdown().await;
            continue;
        }
        let mut remote_hs_buf = [0u8; BT_HANDSHAKE_LEN];
        let hs_res =
            tokio::time::timeout(config.io_timeout, stream.read_exact(&mut remote_hs_buf)).await;
        let Ok(Ok(_)) = hs_res else {
            let _ = stream.shutdown().await;
            continue;
        };
        let Ok(remote_hs) = BtHandshake::decode(&remote_hs_buf) else {
            let _ = stream.shutdown().await;
            continue;
        };
        if !remote_hs.supports_v2() || remote_hs.info_hash_v2_trunc != hs.info_hash_v2_trunc {
            let _ = stream.shutdown().await;
            continue;
        }

        let chunk_starts: Vec<usize> = remaining_chunks.iter().copied().collect();
        for chunk_start in chunk_starts {
            let chunk_start_u32 = u32::try_from(chunk_start)
                .map_err(|_| CollabError::Transport("BEP 52 chunk index exceeds u32".to_owned()))?;
            if !matches!(
                tokio::time::timeout(
                    config.io_timeout,
                    write_bt_message(
                        &mut stream,
                        &BtMessage::HashRequest {
                            pieces_root,
                            base_layer,
                            index: chunk_start_u32,
                            length: chunk_len_u32,
                            proof_layers,
                        },
                    ),
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }

            let mut chunk_ok = false;
            let mut peer_poisoned = false;
            for _ in 0..8 {
                let msg =
                    tokio::time::timeout(config.io_timeout, read_bt_message(&mut stream)).await;
                match msg {
                    Ok(Ok(BtMessage::Hashes {
                        pieces_root: resp_root,
                        base_layer: resp_layer,
                        index: resp_index,
                        length: resp_len,
                        proof_layers: resp_proof,
                        hashes,
                    })) => {
                        let valid_header = bool::from(resp_root.ct_eq(&pieces_root))
                            && resp_layer == base_layer
                            && resp_index == chunk_start_u32
                            && resp_len == chunk_len_u32
                            && resp_proof == proof_layers
                            && hashes.len() == expected_hashes_len;
                        if valid_header
                            && verify_bep52_hash_chunk_proof(
                                pieces_root,
                                piece_count,
                                chunk_start,
                                chunk_len,
                                &hashes[..chunk_len],
                                &hashes[chunk_len..],
                                piece_length,
                            )
                            .is_ok()
                        {
                            let valid_count = (piece_count - chunk_start).min(chunk_len);
                            assembled[chunk_start..chunk_start + valid_count]
                                .copy_from_slice(&hashes[..valid_count]);
                            remaining_chunks.remove(&chunk_start);
                            chunk_ok = true;
                        } else {
                            byzantine_hash_drops = byzantine_hash_drops.saturating_add(1);
                            peer_poisoned = true;
                        }
                        break;
                    }
                    Ok(Ok(BtMessage::HashReject { .. }))
                    | Ok(Ok(BtMessage::Choke))
                    | Ok(Err(_))
                    | Err(_) => break,
                    Ok(Ok(_)) => continue,
                }
            }
            if peer_poisoned || !chunk_ok {
                break;
            }
        }
        let _ = stream.shutdown().await;
    }

    if !remaining_chunks.is_empty() {
        return Err(CollabError::Transport(format!(
            "failed to fetch verified BEP 52 piece layer ({} chunk(s) remaining)",
            remaining_chunks.len()
        )));
    }
    verify_bep52_piece_layer(pieces_root, &assembled, piece_count, piece_length)?;
    Ok(PieceLayerFetchOutcome {
        piece_hashes: assembled,
        ssrf_blocks,
        byzantine_hash_drops,
    })
}

/// Fetches and Merkle-verifies the `BEP 52` piece-hash layer from candidate peers via
/// `HashRequest` / `Hashes` (`BEP 52` §5) for bare magnet targets lacking local `.torrent`
/// `piece layers`.
pub async fn fetch_bep52_piece_layer_from_peers(
    pieces_root: [u8; 32],
    total_bytes: u64,
    piece_length: u32,
    peers: &[SocketAddr],
    config: &BtSessionConfig,
) -> Result<PieceLayerFetchOutcome, CollabError> {
    fetch_bep52_piece_layer_chunked_from_peers(
        pieces_root,
        pieces_root,
        total_bytes,
        piece_length,
        peers,
        BEP52_MAX_HASH_REQUEST_LEN,
        config,
    )
    .await
}

/// Upload budget enforcing public leech-then-stop (`public_inflight_upload_ratio_bps = 10_000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadBudgetTracker {
    private: bool,
    seed_after: bool,
    ratio_bps: u32,
    bytes_downloaded: u64,
    bytes_uploaded: u64,
}

impl UploadBudgetTracker {
    pub const fn new(private: bool, seed_after: bool, ratio_bps: u32) -> Self {
        Self {
            private,
            seed_after,
            ratio_bps,
            bytes_downloaded: 0,
            bytes_uploaded: 0,
        }
    }

    pub fn record_downloaded(&mut self, bytes: u64) {
        self.bytes_downloaded = self.bytes_downloaded.saturating_add(bytes);
    }

    pub fn can_upload(&self, req_len: u32) -> bool {
        if self.private || self.seed_after {
            return true;
        }
        let allowed = self
            .bytes_downloaded
            .saturating_mul(u64::from(self.ratio_bps))
            / 10_000;
        self.bytes_uploaded.saturating_add(u64::from(req_len)) <= allowed
    }

    pub fn record_uploaded(&mut self, bytes: u64) {
        self.bytes_uploaded = self.bytes_uploaded.saturating_add(bytes);
    }

    pub const fn should_exit_at_completion(&self) -> bool {
        !self.seed_after
    }

    pub const fn bytes_downloaded(&self) -> u64 {
        self.bytes_downloaded
    }

    pub const fn bytes_uploaded(&self) -> u64 {
        self.bytes_uploaded
    }
}

/// Schema version for disposable `BEP 52` fast-resume checkpoint files.
pub const FAST_RESUME_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted disposable fast-resume checkpoint file size (`2 MiB`).
pub const MAX_FAST_RESUME_BYTES: usize = 2 * 1024 * 1024;

/// Disposable fast-resume checkpoint persisted under `$XDG_CACHE_HOME/srx/swarm/` (`design/blobs.md` §5).
///
/// Never trusted blindly: every claimed piece index is re-verified on disk against its `BEP 52`
/// piece hash in constant time before skipping it on the wire.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BtFastResumeCheckpoint {
    pub schema_version: u32,
    pub info_hash_v2_hex: String,
    pub pieces_root_hex: String,
    pub file_idx: u32,
    pub total_bytes: u64,
    pub piece_length: u32,
    pub completed_pieces: Vec<u32>,
}

/// Fast-resume and cooperative cancellation (`CMD_BLOB_WORKER_SOFT_UNLOAD`) options.
pub struct BtResumeOptions<'a> {
    pub file_idx: u32,
    pub checkpoint_path: &'a Path,
    pub cancel: Option<tokio::sync::watch::Receiver<bool>>,
}

/// Multi-file fast-resume and cooperative cancellation (`CMD_BLOB_WORKER_SOFT_UNLOAD`) options.
pub struct BtMultiFileResumeOptions<'a> {
    pub checkpoint_dir: &'a Path,
    pub cancel: Option<tokio::sync::watch::Receiver<bool>>,
}

fn hex_lower_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn validate_checkpoint_path(path: &Path) -> Result<(), CollabError> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || path.to_string_lossy().chars().any(is_unsafe_path_char)
    {
        return Err(CollabError::Io(
            "fast-resume checkpoint path is empty, traverses parent, or contains unsafe chars"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Returns the default disposable fast-resume directory (`$XDG_CACHE_HOME/srx/swarm/`).
pub fn default_fast_resume_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("srx").join("swarm"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".cache").join("srx").join("swarm"))
}

fn is_valid_lower_hex_32(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_fast_resume_checkpoint(cp: &BtFastResumeCheckpoint) -> Result<(), CollabError> {
    if cp.schema_version != FAST_RESUME_SCHEMA_VERSION {
        return Err(CollabError::Transport(format!(
            "unsupported fast-resume schema_version {}",
            cp.schema_version
        )));
    }
    if !is_valid_lower_hex_32(&cp.info_hash_v2_hex)
        || !cp.info_hash_v2_hex.bytes().any(|b| b != b'0')
    {
        return Err(CollabError::Transport(
            "fast-resume info_hash_v2_hex must be 64 non-zero lowercase hex chars".to_owned(),
        ));
    }
    if !is_valid_lower_hex_32(&cp.pieces_root_hex)
        || (cp.total_bytes > 0 && !cp.pieces_root_hex.bytes().any(|b| b != b'0'))
    {
        return Err(CollabError::Transport(
            "fast-resume pieces_root_hex must be 64 lowercase hex chars (non-zero for non-empty file)"
                .to_owned(),
        ));
    }
    if cp.file_idx >= MAX_BLOB_FILE_COUNT {
        return Err(CollabError::Transport(format!(
            "fast-resume file_idx {} exceeds {MAX_BLOB_FILE_COUNT}",
            cp.file_idx
        )));
    }
    let _ = bep52_piece_layer_index(cp.piece_length)?;
    if cp.completed_pieces.len() > MAX_BLOB_PIECE_COUNT as usize {
        return Err(CollabError::Transport(format!(
            "fast-resume completed_pieces exceeds {MAX_BLOB_PIECE_COUNT}"
        )));
    }
    let piece_count = cp.total_bytes.div_ceil(u64::from(cp.piece_length));
    let mut seen = BTreeSet::new();
    for &p in &cp.completed_pieces {
        if u64::from(p) >= piece_count {
            return Err(CollabError::Transport(format!(
                "fast-resume piece index {p} out of range (piece_count={piece_count})"
            )));
        }
        if !seen.insert(p) {
            return Err(CollabError::Transport(format!(
                "fast-resume duplicate piece index {p}"
            )));
        }
    }
    Ok(())
}

/// Atomically persists a validated [`BtFastResumeCheckpoint`] (`0o600`, `O_NOFOLLOW`, temp+rename).
pub fn save_fast_resume_checkpoint(
    path: &Path,
    checkpoint: &BtFastResumeCheckpoint,
) -> Result<(), CollabError> {
    validate_checkpoint_path(path)?;
    validate_fast_resume_checkpoint(checkpoint)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            CollabError::Io("fast-resume checkpoint missing parent directory".to_owned())
        })?;
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(CollabError::Io(
                    "fast-resume parent must be a real non-symlink directory".to_owned(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)
                .map_err(|err| CollabError::Io(format!("create fast-resume dir: {err}")))?;
            let meta = fs::symlink_metadata(parent)
                .map_err(|err| CollabError::Io(format!("stat fast-resume dir: {err}")))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(CollabError::Io(
                    "fast-resume parent must be a real non-symlink directory".to_owned(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .map_err(|err| CollabError::Io(format!("chmod fast-resume dir: {err}")))?;
            }
        }
        Err(e) => return Err(CollabError::Io(format!("stat fast-resume dir: {e}"))),
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(CollabError::Io(
            "fast-resume checkpoint destination must be a regular non-symlink file".to_owned(),
        ));
    }

    let encoded = serde_json::to_vec(checkpoint)
        .map_err(|e| CollabError::Transport(format!("encode fast-resume checkpoint: {e}")))?;
    if encoded.len() > MAX_FAST_RESUME_BYTES {
        return Err(CollabError::Transport(format!(
            "fast-resume checkpoint exceeds {MAX_FAST_RESUME_BYTES} bytes"
        )));
    }
    let tmp_name = format!(
        ".resume-tmp-{}-{}",
        std::process::id(),
        Uuid::now_v7().simple()
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| CollabError::Io(format!("create temp fast-resume checkpoint: {e}")))?;
    let write_res = file.write_all(&encoded).and_then(|()| file.sync_data());
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CollabError::Io(format!(
            "write temp fast-resume checkpoint: {e}"
        )));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CollabError::Io(format!(
            "rename fast-resume checkpoint: {e}"
        )));
    }
    Ok(())
}

/// Loads and validates a disposable [`BtFastResumeCheckpoint`] if present on disk.
pub fn load_fast_resume_checkpoint(
    path: &Path,
) -> Result<Option<BtFastResumeCheckpoint>, CollabError> {
    validate_checkpoint_path(path)?;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CollabError::Io(format!("stat fast-resume: {e}"))),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CollabError::Io(
            "fast-resume checkpoint must be a regular non-symlink file".to_owned(),
        ));
    }
    if meta.len() > MAX_FAST_RESUME_BYTES as u64 {
        return Err(CollabError::Transport(format!(
            "fast-resume checkpoint exceeds {MAX_FAST_RESUME_BYTES} bytes"
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| CollabError::Io(format!("open fast-resume checkpoint: {e}")))?;
    let fmeta = file
        .metadata()
        .map_err(|e| CollabError::Io(format!("fstat fast-resume checkpoint: {e}")))?;
    if !fmeta.is_file() {
        return Err(CollabError::Io(
            "fast-resume checkpoint must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(CollabError::Io(
                "fast-resume checkpoint changed between stat and open".to_owned(),
            ));
        }
        if fmeta.nlink() != 1 {
            return Err(CollabError::Io(
                "fast-resume checkpoint must not be a hardlink".to_owned(),
            ));
        }
    }
    let mut buf = Vec::with_capacity(
        usize::try_from(fmeta.len())
            .unwrap_or(0)
            .min(MAX_FAST_RESUME_BYTES),
    );
    file.take(MAX_FAST_RESUME_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CollabError::Io(format!("read fast-resume checkpoint: {e}")))?;
    if buf.len() > MAX_FAST_RESUME_BYTES {
        return Err(CollabError::Transport(format!(
            "fast-resume checkpoint exceeds {MAX_FAST_RESUME_BYTES} bytes"
        )));
    }
    let cp: BtFastResumeCheckpoint = serde_json::from_slice(&buf)
        .map_err(|e| CollabError::Transport(format!("decode fast-resume checkpoint: {e}")))?;
    validate_fast_resume_checkpoint(&cp)?;
    Ok(Some(cp))
}

async fn wait_cancel(cancel: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    match cancel.as_mut() {
        Some(rx) => loop {
            if *rx.borrow() {
                return;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        },
        None => std::future::pending::<()>().await,
    }
}

/// Outcome returned by [`BtLeechClient::fetch_file_to_staging_slot`] or
/// [`BtLeechClient::fetch_file_to_staging_slot_resumable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtFetchOutcome {
    pub bytes_downloaded: u64,
    pub bytes_resumed: u64,
    pub pieces_resumed: u32,
    pub bytes_uploaded: u64,
    pub upload_cap_chokes: u64,
    pub have_indices_broadcast: Vec<u32>,
    pub exited_at_completion: bool,
    pub audit: BlobAuditCounters,
}

impl BtFetchOutcome {
    /// Returns total verified bytes present in the staging slot (`downloaded + resumed`).
    pub const fn total_bytes_staged(&self) -> u64 {
        self.bytes_downloaded.saturating_add(self.bytes_resumed)
    }
}

/// Specification for one file inside a multi-file `BEP 52` torrent fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtTorrentFileSpec {
    pub rel_path: String,
    pub byte_len: u64,
    pub pieces_root: Option<[u8; 32]>,
    pub piece_hashes: Vec<[u8; 32]>,
}

/// Metadata for one verified file materialized into a flat staging slot (`<idx>.part`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedBtFile {
    pub file_idx: u32,
    pub rel_path: String,
    pub byte_len: u64,
    pub staging_slot: PathBuf,
}

/// Outcome returned by [`BtLeechClient::fetch_torrent_files_to_staging_dir`] or
/// [`BtLeechClient::fetch_torrent_files_to_staging_dir_resumable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtTorrentFetchOutcome {
    pub files: Vec<StagedBtFile>,
    pub bytes_downloaded: u64,
    pub bytes_resumed: u64,
    pub pieces_resumed: u32,
    pub bytes_uploaded: u64,
    pub upload_cap_chokes: u64,
    pub have_indices_broadcast: Vec<u32>,
    pub exited_at_completion: bool,
    pub audit: BlobAuditCounters,
}

impl BtTorrentFetchOutcome {
    /// Returns total verified bytes staged across all files (`downloaded + resumed`).
    pub const fn total_bytes_staged(&self) -> u64 {
        self.bytes_downloaded.saturating_add(self.bytes_resumed)
    }
}

fn open_staging_slot_file(
    staging_slot: &Path,
    total_bytes: u64,
) -> Result<std::fs::File, CollabError> {
    if staging_slot.as_os_str().is_empty()
        || staging_slot
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || staging_slot
            .to_string_lossy()
            .chars()
            .any(is_unsafe_path_char)
    {
        return Err(CollabError::Io(
            "staging slot path is empty, traverses parent, or contains unsafe chars".to_owned(),
        ));
    }
    if let Some(parent) = staging_slot.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CollabError::Io(
                        "staging parent must be a real non-symlink directory".to_owned(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(parent)
                    .map_err(|err| CollabError::Io(format!("create staging parent: {err}")))?;
                let meta = fs::symlink_metadata(parent)
                    .map_err(|err| CollabError::Io(format!("stat staging parent: {err}")))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CollabError::Io(
                        "staging parent must be a real non-symlink directory".to_owned(),
                    ));
                }
            }
            Err(e) => {
                return Err(CollabError::Io(format!("stat staging parent: {e}")));
            }
        }
    }
    match fs::symlink_metadata(staging_slot) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CollabError::Io(
                    "staging slot must be a regular non-symlink file".to_owned(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CollabError::Io(format!("stat staging slot: {e}")));
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600);
    }
    let file = opts
        .open(staging_slot)
        .map_err(|e| CollabError::Io(format!("open staging slot: {e}")))?;
    let slot_meta = file
        .metadata()
        .map_err(|e| CollabError::Io(format!("stat staging slot: {e}")))?;
    if !slot_meta.is_file() {
        return Err(CollabError::Io(
            "staging slot must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if slot_meta.nlink() != 1 {
            return Err(CollabError::Io(
                "staging slot must not be a hardlink".to_owned(),
            ));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| CollabError::Io(format!("chmod staging slot: {e}")))?;
    }
    file.set_len(total_bytes)
        .map_err(|e| CollabError::Io(format!("preallocate staging slot: {e}")))?;
    Ok(file)
}

/// Clean-room `BEP 52` piece-verified leech client.
pub struct BtLeechClient;

impl BtLeechClient {
    /// Downloads a single file across candidate `peers` into flat `staging_slot`, strictly
    /// verifying every piece against `expected_piece_hashes` BEFORE writing or broadcasting
    /// `Have`, enforcing SSRF checks, zero DHT/LSD/PEX on private swarms, and upload caps.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_file_to_staging_slot(
        btmh_sha256: [u8; 32],
        expected_piece_hashes: &[[u8; 32]],
        total_bytes: u64,
        piece_length: u32,
        peers: &[SocketAddr],
        staging_slot: &Path,
        config: &BtSessionConfig,
    ) -> Result<BtFetchOutcome, CollabError> {
        Self::fetch_file_at_piece_offset(
            btmh_sha256,
            btmh_sha256,
            expected_piece_hashes,
            total_bytes,
            piece_length,
            0,
            peers,
            staging_slot,
            config,
            None,
            false,
        )
        .await
    }

    /// Downloads a single file with Merkle-verified fast-resume checkpointing and cooperative
    /// `CMD_BLOB_WORKER_SOFT_UNLOAD` cancellation flushing.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_file_to_staging_slot_resumable(
        btmh_sha256: [u8; 32],
        expected_piece_hashes: &[[u8; 32]],
        total_bytes: u64,
        piece_length: u32,
        peers: &[SocketAddr],
        staging_slot: &Path,
        config: &BtSessionConfig,
        resume: BtResumeOptions<'_>,
    ) -> Result<BtFetchOutcome, CollabError> {
        Self::fetch_file_at_piece_offset(
            btmh_sha256,
            btmh_sha256,
            expected_piece_hashes,
            total_bytes,
            piece_length,
            0,
            peers,
            staging_slot,
            config,
            Some(resume),
            false,
        )
        .await
    }

    /// Downloads every file of a multi-file `BEP 52` torrent into flat `<idx>.part` slots under
    /// `staging_dir` using piece-aligned wire indices across files (`BEP 52` §4).
    pub async fn fetch_torrent_files_to_staging_dir(
        info_hash_v2: [u8; 32],
        piece_length: u32,
        files: &[BtTorrentFileSpec],
        peers: &[SocketAddr],
        staging_dir: &Path,
        config: &BtSessionConfig,
    ) -> Result<BtTorrentFetchOutcome, CollabError> {
        Self::fetch_torrent_files_inner(
            info_hash_v2,
            piece_length,
            files,
            peers,
            staging_dir,
            config,
            None,
        )
        .await
    }

    /// Downloads every file of a multi-file `BEP 52` torrent with per-file Merkle-verified
    /// fast-resume checkpoints and cooperative `CMD_BLOB_WORKER_SOFT_UNLOAD` cancellation.
    pub async fn fetch_torrent_files_to_staging_dir_resumable(
        info_hash_v2: [u8; 32],
        piece_length: u32,
        files: &[BtTorrentFileSpec],
        peers: &[SocketAddr],
        staging_dir: &Path,
        config: &BtSessionConfig,
        resume: BtMultiFileResumeOptions<'_>,
    ) -> Result<BtTorrentFetchOutcome, CollabError> {
        Self::fetch_torrent_files_inner(
            info_hash_v2,
            piece_length,
            files,
            peers,
            staging_dir,
            config,
            Some(resume),
        )
        .await
    }

    async fn fetch_torrent_files_inner(
        info_hash_v2: [u8; 32],
        piece_length: u32,
        files: &[BtTorrentFileSpec],
        peers: &[SocketAddr],
        staging_dir: &Path,
        config: &BtSessionConfig,
        mut resume: Option<BtMultiFileResumeOptions<'_>>,
    ) -> Result<BtTorrentFetchOutcome, CollabError> {
        config.validate()?;
        let _ = bep52_piece_layer_index(piece_length)?;
        if files.is_empty() || files.len() > MAX_BLOB_FILE_COUNT as usize {
            return Err(CollabError::Transport(format!(
                "torrent file count {} outside 1..={MAX_BLOB_FILE_COUNT}",
                files.len()
            )));
        }
        let entries: Vec<Bep52FileEntry> = files
            .iter()
            .map(|f| Bep52FileEntry {
                rel_path: f.rel_path.clone(),
                byte_len: f.byte_len,
                pieces_root: f.pieces_root,
            })
            .collect();
        validate_file_list_collisions(&entries)?;

        if staging_dir.as_os_str().is_empty()
            || staging_dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || staging_dir
                .to_string_lossy()
                .chars()
                .any(is_unsafe_path_char)
        {
            return Err(CollabError::Io(
                "staging dir path is empty, traverses parent, or contains unsafe chars".to_owned(),
            ));
        }
        match fs::symlink_metadata(staging_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CollabError::Io(
                        "staging dir must be a regular non-symlink directory".to_owned(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(staging_dir)
                    .map_err(|err| CollabError::Io(format!("create staging dir: {err}")))?;
                let meta = fs::symlink_metadata(staging_dir)
                    .map_err(|err| CollabError::Io(format!("stat staging dir: {err}")))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(CollabError::Io(
                        "staging dir must be a regular non-symlink directory".to_owned(),
                    ));
                }
            }
            Err(e) => {
                return Err(CollabError::Io(format!("stat staging dir: {e}")));
            }
        }

        let mut cancel_rx = resume.as_mut().and_then(|r| r.cancel.take());
        let checkpoint_dir = resume.as_ref().map(|r| r.checkpoint_dir);
        if let Some(cp_dir) = checkpoint_dir {
            validate_checkpoint_path(cp_dir)?;
            match fs::symlink_metadata(cp_dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(CollabError::Io(
                            "fast-resume checkpoint dir must be a regular non-symlink directory"
                                .to_owned(),
                        ));
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(cp_dir, fs::Permissions::from_mode(0o700)).map_err(
                            |err| {
                                CollabError::Io(format!("chmod fast-resume checkpoint dir: {err}"))
                            },
                        )?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir_all(cp_dir).map_err(|err| {
                        CollabError::Io(format!("create fast-resume checkpoint dir: {err}"))
                    })?;
                    let meta = fs::symlink_metadata(cp_dir).map_err(|err| {
                        CollabError::Io(format!("stat fast-resume checkpoint dir: {err}"))
                    })?;
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(CollabError::Io(
                            "fast-resume checkpoint dir must be a regular non-symlink directory"
                                .to_owned(),
                        ));
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(cp_dir, fs::Permissions::from_mode(0o700)).map_err(
                            |err| {
                                CollabError::Io(format!("chmod fast-resume checkpoint dir: {err}"))
                            },
                        )?;
                    }
                }
                Err(e) => {
                    return Err(CollabError::Io(format!(
                        "stat fast-resume checkpoint dir: {e}"
                    )));
                }
            }
        }

        let mut piece_offset = 0u32;
        let mut staged_files = Vec::with_capacity(files.len());
        let mut checkpoint_paths = Vec::with_capacity(files.len());
        let mut bytes_downloaded = 0u64;
        let mut bytes_resumed = 0u64;
        let mut pieces_resumed = 0u32;
        let mut bytes_uploaded = 0u64;
        let mut upload_cap_chokes = 0u64;
        let mut have_indices_broadcast = Vec::new();
        let mut exited_at_completion = !config.seed_after;
        let mut audit = BlobAuditCounters {
            dht_packets_sent: 0,
            pex_peers_exchanged: 0,
            lsd_packets_sent: 0,
            ssrf_tracker_blocks: 0,
            byzantine_pieces_dropped: 0,
            egress_enforcement: "bt_ssrf_checked".to_owned(),
            tracker_hosts_sanitized: Vec::new(),
        };

        for (idx, spec) in files.iter().enumerate() {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(CollabError::Transport(
                    "bt multi-file fetch soft-unloaded".to_owned(),
                ));
            }
            let clean_rel = validate_torrent_rel_path(&spec.rel_path)?;
            let slot = staging_dir.join(format!("{idx}.part"));
            let file_idx = u32::try_from(idx)
                .map_err(|_| CollabError::Transport("torrent file index overflow".to_owned()))?;
            if spec.byte_len == 0 {
                if spec.pieces_root.is_some() || !spec.piece_hashes.is_empty() {
                    return Err(CollabError::Transport(format!(
                        "empty BEP 52 file '{clean_rel}' must not carry pieces_root or hashes"
                    )));
                }
                let file = open_staging_slot_file(&slot, 0)?;
                drop(file);
                staged_files.push(StagedBtFile {
                    file_idx,
                    rel_path: clean_rel,
                    byte_len: 0,
                    staging_slot: slot,
                });
                continue;
            }
            let Some(file_root) = spec.pieces_root else {
                return Err(CollabError::Transport(format!(
                    "non-empty BEP 52 file '{clean_rel}' missing pieces_root"
                )));
            };
            let file_pieces_u64 = spec.byte_len.div_ceil(u64::from(piece_length));
            if u64::from(piece_offset).saturating_add(file_pieces_u64)
                > u64::from(MAX_BLOB_PIECE_COUNT)
            {
                return Err(CollabError::Transport(format!(
                    "multi-file torrent piece count exceeds {MAX_BLOB_PIECE_COUNT}"
                )));
            }
            let piece_hashes = if spec.piece_hashes.is_empty() {
                let layer_out = tokio::select! {
                    biased;
                    _ = wait_cancel(&mut cancel_rx) => {
                        return Err(CollabError::Transport(
                            "bt multi-file fetch soft-unloaded during piece-layer fetch".to_owned(),
                        ));
                    }
                    res = fetch_bep52_piece_layer_chunked_from_peers(
                        info_hash_v2,
                        file_root,
                        spec.byte_len,
                        piece_length,
                        peers,
                        BEP52_MAX_HASH_REQUEST_LEN,
                        config,
                    ) => res?,
                };
                audit.ssrf_tracker_blocks = audit
                    .ssrf_tracker_blocks
                    .saturating_add(layer_out.ssrf_blocks);
                audit.byzantine_pieces_dropped = audit
                    .byzantine_pieces_dropped
                    .saturating_add(layer_out.byzantine_hash_drops);
                layer_out.piece_hashes
            } else {
                spec.piece_hashes.clone()
            };
            let cp_path = checkpoint_dir.map(|dir| {
                let p = dir.join(format!(".resume-{file_idx}.json"));
                checkpoint_paths.push(p.clone());
                p
            });
            let file_resume = cp_path.as_deref().map(|p| BtResumeOptions {
                file_idx,
                checkpoint_path: p,
                cancel: cancel_rx.clone(),
            });
            let outcome = Self::fetch_file_at_piece_offset(
                info_hash_v2,
                file_root,
                &piece_hashes,
                spec.byte_len,
                piece_length,
                piece_offset,
                peers,
                &slot,
                config,
                file_resume,
                true,
            )
            .await?;
            let staged_total = outcome.total_bytes_staged();
            bytes_downloaded = bytes_downloaded.saturating_add(outcome.bytes_downloaded);
            bytes_resumed = bytes_resumed.saturating_add(outcome.bytes_resumed);
            pieces_resumed = pieces_resumed.saturating_add(outcome.pieces_resumed);
            bytes_uploaded = bytes_uploaded.saturating_add(outcome.bytes_uploaded);
            upload_cap_chokes = upload_cap_chokes.saturating_add(outcome.upload_cap_chokes);
            exited_at_completion &= outcome.exited_at_completion;
            have_indices_broadcast.extend(outcome.have_indices_broadcast);
            audit.ssrf_tracker_blocks = audit
                .ssrf_tracker_blocks
                .saturating_add(outcome.audit.ssrf_tracker_blocks);
            audit.byzantine_pieces_dropped = audit
                .byzantine_pieces_dropped
                .saturating_add(outcome.audit.byzantine_pieces_dropped);
            staged_files.push(StagedBtFile {
                file_idx,
                rel_path: clean_rel,
                byte_len: staged_total,
                staging_slot: slot,
            });
            piece_offset = piece_offset
                .checked_add(file_pieces_u64 as u32)
                .ok_or_else(|| CollabError::Transport("piece index offset overflow".to_owned()))?;
        }

        for cp in &checkpoint_paths {
            let _ = fs::remove_file(cp);
        }

        Ok(BtTorrentFetchOutcome {
            files: staged_files,
            bytes_downloaded,
            bytes_resumed,
            pieces_resumed,
            bytes_uploaded,
            upload_cap_chokes,
            have_indices_broadcast,
            exited_at_completion,
            audit,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_file_at_piece_offset(
        info_hash_v2: [u8; 32],
        pieces_root: [u8; 32],
        expected_piece_hashes: &[[u8; 32]],
        total_bytes: u64,
        piece_length: u32,
        piece_index_offset: u32,
        peers: &[SocketAddr],
        staging_slot: &Path,
        config: &BtSessionConfig,
        mut resume: Option<BtResumeOptions<'_>>,
        keep_checkpoint_on_complete: bool,
    ) -> Result<BtFetchOutcome, CollabError> {
        config.validate()?;
        if piece_length == 0
            || piece_length > MAX_BT_PIECE_BYTES
            || !piece_length.is_multiple_of(BEP52_BLOCK_BYTES as u32)
        {
            return Err(CollabError::Transport(
                "piece_length must be a positive multiple of 16 KiB within 64 MiB".to_owned(),
            ));
        }
        let expected_pieces = if total_bytes == 0 {
            if !expected_piece_hashes.is_empty() {
                return Err(CollabError::Transport(
                    "empty BEP 52 payload must carry zero piece hashes".to_owned(),
                ));
            }
            0usize
        } else {
            let count = total_bytes.div_ceil(u64::from(piece_length));
            usize::try_from(count)
                .ok()
                .filter(|&c| u32::try_from(c).is_ok())
                .ok_or_else(|| {
                    CollabError::Transport("BEP 52 piece count exceeds u32 bounds".to_owned())
                })?
        };
        if piece_index_offset
            .checked_add(expected_pieces as u32)
            .is_none()
        {
            return Err(CollabError::Transport(
                "BEP 52 wire piece index overflows u32".to_owned(),
            ));
        }
        if total_bytes > 0 {
            verify_bep52_piece_layer(
                pieces_root,
                expected_piece_hashes,
                expected_pieces,
                piece_length,
            )?;
        }
        let piece_leaves = bep52_piece_leaves(total_bytes, piece_length);

        let mut file = open_staging_slot_file(staging_slot, total_bytes)?;

        let mut remaining: BTreeSet<u32> = (0..expected_pieces as u32).collect();
        let mut completed: BTreeSet<u32> = BTreeSet::new();
        let mut pieces_resumed = 0u32;
        let mut bytes_resumed = 0u64;
        let mut cancel_rx = resume.as_mut().and_then(|r| r.cancel.take());

        // Re-verify every claimed checkpoint piece on disk against its BEP 52 Merkle hash.
        if let Some(opts) = resume.as_ref()
            && total_bytes > 0
            && let Ok(Some(cp)) = load_fast_resume_checkpoint(opts.checkpoint_path)
            && cp.info_hash_v2_hex == hex_lower_32(&info_hash_v2)
            && cp.pieces_root_hex == hex_lower_32(&pieces_root)
            && cp.file_idx == opts.file_idx
            && cp.total_bytes == total_bytes
            && cp.piece_length == piece_length
        {
            for idx in cp.completed_pieces {
                if (idx as usize) >= expected_pieces || !remaining.contains(&idx) {
                    continue;
                }
                let offset = u64::from(idx).saturating_mul(u64::from(piece_length));
                let this_piece_len =
                    (total_bytes.saturating_sub(offset)).min(u64::from(piece_length)) as usize;
                let mut verify_buf = vec![0u8; this_piece_len];
                if file.seek(SeekFrom::Start(offset)).is_err()
                    || file.read_exact(&mut verify_buf).is_err()
                {
                    continue;
                }
                let actual = compute_bep52_piece_hash(&verify_buf, piece_leaves);
                if bool::from(actual.ct_eq(&expected_piece_hashes[idx as usize])) {
                    remaining.remove(&idx);
                    completed.insert(idx);
                    pieces_resumed = pieces_resumed.saturating_add(1);
                    bytes_resumed = bytes_resumed.saturating_add(this_piece_len as u64);
                }
            }
        }

        let mut have_indices_broadcast = Vec::with_capacity(expected_pieces);
        let mut upload_budget = UploadBudgetTracker::new(
            config.private,
            config.seed_after,
            config.public_inflight_upload_ratio_bps,
        );
        let mut upload_cap_chokes = 0u64;
        let mut audit = BlobAuditCounters {
            dht_packets_sent: 0,
            pex_peers_exchanged: 0,
            lsd_packets_sent: 0,
            ssrf_tracker_blocks: 0,
            byzantine_pieces_dropped: 0,
            egress_enforcement: "bt_ssrf_checked".to_owned(),
            tracker_hosts_sanitized: Vec::new(),
        };

        let mut peer_id = [0u8; 20];
        peer_id[..8].copy_from_slice(b"-SRX001-");

        let mut cancelled = false;
        for &peer_addr in peers {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                cancelled = true;
                break;
            }
            if remaining.is_empty() {
                break;
            }
            if validate_peer_addr(peer_addr, config).is_err() {
                audit.ssrf_tracker_blocks = audit.ssrf_tracker_blocks.saturating_add(1);
                continue;
            }
            let Ok(mut stream) = connect_peer_checked(peer_addr, config).await else {
                continue;
            };

            let hs = BtHandshake::new_v2(info_hash_v2, peer_id);
            if !matches!(
                tokio::time::timeout(config.io_timeout, stream.write_all(&hs.encode())).await,
                Ok(Ok(()))
            ) {
                continue;
            }
            let mut remote_hs_buf = [0u8; BT_HANDSHAKE_LEN];
            let hs_res =
                tokio::time::timeout(config.io_timeout, stream.read_exact(&mut remote_hs_buf))
                    .await;
            let Ok(Ok(_)) = hs_res else {
                continue;
            };
            let Ok(remote_hs) = BtHandshake::decode(&remote_hs_buf) else {
                continue;
            };
            if !remote_hs.supports_v2() || remote_hs.info_hash_v2_trunc != hs.info_hash_v2_trunc {
                continue;
            }
            if !matches!(
                tokio::time::timeout(
                    config.io_timeout,
                    write_bt_message(&mut stream, &BtMessage::Interested),
                )
                .await,
                Ok(Ok(()))
            ) {
                continue;
            }

            // Wait for Unchoke while handling optional Bitfield/Have/KeepAlive.
            let mut unchoked = false;
            for _ in 0..8 {
                let msg =
                    tokio::time::timeout(config.io_timeout, read_bt_message(&mut stream)).await;
                match msg {
                    Ok(Ok(BtMessage::Unchoke)) => {
                        unchoked = true;
                        break;
                    }
                    Ok(Ok(BtMessage::Choke)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(_)) => continue,
                }
            }
            if !unchoked {
                continue;
            }

            // Download remaining pieces sequentially from this peer.
            let candidates: Vec<u32> = remaining.iter().copied().collect();
            let mut peer_poisoned = false;
            for local_idx in candidates {
                if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                    cancelled = true;
                    break;
                }
                let wire_idx = piece_index_offset + local_idx;
                let offset = u64::from(local_idx).saturating_mul(u64::from(piece_length));
                let this_piece_len =
                    (total_bytes.saturating_sub(offset)).min(u64::from(piece_length)) as usize;
                let mut piece_buf = vec![0u8; this_piece_len];
                let num_blocks = this_piece_len.div_ceil(BEP52_BLOCK_BYTES);
                let mut got_blocks = vec![false; num_blocks];

                let mut req_failed = false;
                for block_idx in 0..num_blocks {
                    let begin = block_idx * BEP52_BLOCK_BYTES;
                    let len = (this_piece_len - begin).min(BEP52_BLOCK_BYTES);
                    if !matches!(
                        tokio::time::timeout(
                            config.io_timeout,
                            write_bt_message(
                                &mut stream,
                                &BtMessage::Request {
                                    index: wire_idx,
                                    begin: begin as u32,
                                    length: len as u32,
                                },
                            ),
                        )
                        .await,
                        Ok(Ok(()))
                    ) {
                        req_failed = true;
                        break;
                    }
                }
                if req_failed {
                    break;
                }

                let mut blocks_done = 0usize;
                let max_msgs = num_blocks.saturating_mul(8).max(64);
                let mut seen_msgs = 0usize;
                while blocks_done < num_blocks {
                    seen_msgs = seen_msgs.saturating_add(1);
                    if seen_msgs > max_msgs {
                        peer_poisoned = true;
                        break;
                    }
                    let msg = tokio::select! {
                        biased;
                        _ = wait_cancel(&mut cancel_rx) => {
                            cancelled = true;
                            break;
                        }
                        res = tokio::time::timeout(config.io_timeout, read_bt_message(&mut stream)) => res,
                    };
                    match msg {
                        Ok(Ok(BtMessage::Piece {
                            index,
                            begin,
                            block,
                        })) if index == wire_idx => {
                            let begin_usize = begin as usize;
                            let expected_len = this_piece_len
                                .saturating_sub(begin_usize)
                                .min(BEP52_BLOCK_BYTES);
                            let bidx = begin_usize / BEP52_BLOCK_BYTES;
                            if !begin_usize.is_multiple_of(BEP52_BLOCK_BYTES)
                                || block.len() != expected_len
                                || begin_usize.saturating_add(block.len()) > this_piece_len
                                || bidx >= num_blocks
                                || got_blocks[bidx]
                            {
                                peer_poisoned = true;
                                break;
                            }
                            piece_buf[begin_usize..begin_usize + block.len()]
                                .copy_from_slice(&block);
                            got_blocks[bidx] = true;
                            blocks_done += 1;
                        }
                        Ok(Ok(BtMessage::Request {
                            index,
                            begin,
                            length,
                        })) => {
                            handle_peer_upload_request(
                                &mut stream,
                                &mut file,
                                &completed,
                                piece_length,
                                piece_index_offset,
                                total_bytes,
                                config.io_timeout,
                                &mut upload_budget,
                                &mut upload_cap_chokes,
                                index,
                                begin,
                                length,
                            )
                            .await?;
                        }
                        Ok(Ok(BtMessage::Choke)) | Ok(Err(_)) | Err(_) => {
                            req_failed = true;
                            break;
                        }
                        Ok(Ok(_)) => continue,
                    }
                }
                if cancelled || peer_poisoned || req_failed || blocks_done < num_blocks {
                    break;
                }

                // Critical ADR-0016 invariant: verify BEP 52 piece hash BEFORE writing or sending Have.
                let actual_hash = compute_bep52_piece_hash(&piece_buf, piece_leaves);
                if !bool::from(actual_hash.ct_eq(&expected_piece_hashes[local_idx as usize])) {
                    audit.byzantine_pieces_dropped =
                        audit.byzantine_pieces_dropped.saturating_add(1);
                    peer_poisoned = true;
                    break;
                }

                file.seek(SeekFrom::Start(offset))
                    .map_err(|e| CollabError::Io(format!("seek staging slot: {e}")))?;
                file.write_all(&piece_buf)
                    .map_err(|e| CollabError::Io(format!("write staging slot: {e}")))?;
                upload_budget.record_downloaded(piece_buf.len() as u64);
                remaining.remove(&local_idx);
                completed.insert(local_idx);
                have_indices_broadcast.push(wire_idx);
                let _ = tokio::time::timeout(
                    config.io_timeout,
                    write_bt_message(
                        &mut stream,
                        &BtMessage::Have {
                            piece_index: wire_idx,
                        },
                    ),
                )
                .await;
            }

            // Close stream cleanly on cancel, Byzantine disconnect, or leech-then-stop completion.
            let _ = stream.shutdown().await;
            if cancelled {
                break;
            }
            if peer_poisoned {
                continue;
            }
        }

        let _ = apply_nocache_hint(&file);
        let _ = flush_and_drop_page_cache(&file, 0, total_bytes);
        drop(file);

        if !remaining.is_empty() {
            if let Some(opts) = resume.as_ref()
                && !completed.is_empty()
            {
                let cp = BtFastResumeCheckpoint {
                    schema_version: FAST_RESUME_SCHEMA_VERSION,
                    info_hash_v2_hex: hex_lower_32(&info_hash_v2),
                    pieces_root_hex: hex_lower_32(&pieces_root),
                    file_idx: opts.file_idx,
                    total_bytes,
                    piece_length,
                    completed_pieces: completed.iter().copied().collect(),
                };
                save_fast_resume_checkpoint(opts.checkpoint_path, &cp)?;
            }
            if cancelled {
                return Err(CollabError::Transport(format!(
                    "bt fetch soft-unloaded: {} piece(s) checkpointed, {} remaining",
                    completed.len(),
                    remaining.len()
                )));
            }
            return Err(CollabError::Transport(format!(
                "incomplete BEP 52 download: {} piece(s) remaining",
                remaining.len()
            )));
        }

        if let Some(opts) = resume.as_ref() {
            if keep_checkpoint_on_complete && total_bytes > 0 {
                let cp = BtFastResumeCheckpoint {
                    schema_version: FAST_RESUME_SCHEMA_VERSION,
                    info_hash_v2_hex: hex_lower_32(&info_hash_v2),
                    pieces_root_hex: hex_lower_32(&pieces_root),
                    file_idx: opts.file_idx,
                    total_bytes,
                    piece_length,
                    completed_pieces: completed.iter().copied().collect(),
                };
                save_fast_resume_checkpoint(opts.checkpoint_path, &cp)?;
            } else {
                let _ = fs::remove_file(opts.checkpoint_path);
            }
        }

        Ok(BtFetchOutcome {
            bytes_downloaded: upload_budget.bytes_downloaded(),
            bytes_resumed,
            pieces_resumed,
            bytes_uploaded: upload_budget.bytes_uploaded(),
            upload_cap_chokes,
            have_indices_broadcast,
            exited_at_completion: upload_budget.should_exit_at_completion(),
            audit,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_peer_upload_request(
    stream: &mut TcpStream,
    file: &mut std::fs::File,
    completed: &BTreeSet<u32>,
    piece_length: u32,
    piece_index_offset: u32,
    total_bytes: u64,
    io_timeout: Duration,
    upload_budget: &mut UploadBudgetTracker,
    upload_cap_chokes: &mut u64,
    index: u32,
    begin: u32,
    length: u32,
) -> Result<(), CollabError> {
    let Some(local_idx) = index.checked_sub(piece_index_offset) else {
        *upload_cap_chokes = upload_cap_chokes.saturating_add(1);
        let _ = tokio::time::timeout(io_timeout, write_bt_message(stream, &BtMessage::Choke)).await;
        return Ok(());
    };
    if !completed.contains(&local_idx)
        || length == 0
        || length as usize > BEP52_BLOCK_BYTES * 4
        || u64::from(begin).saturating_add(u64::from(length)) > u64::from(piece_length)
    {
        *upload_cap_chokes = upload_cap_chokes.saturating_add(1);
        let _ = tokio::time::timeout(io_timeout, write_bt_message(stream, &BtMessage::Choke)).await;
        return Ok(());
    }
    if !upload_budget.can_upload(length) {
        *upload_cap_chokes = upload_cap_chokes.saturating_add(1);
        let _ = tokio::time::timeout(io_timeout, write_bt_message(stream, &BtMessage::Choke)).await;
        return Ok(());
    }
    let abs_off = u64::from(local_idx)
        .saturating_mul(u64::from(piece_length))
        .saturating_add(u64::from(begin));
    if abs_off.saturating_add(u64::from(length)) > total_bytes {
        *upload_cap_chokes = upload_cap_chokes.saturating_add(1);
        let _ = tokio::time::timeout(io_timeout, write_bt_message(stream, &BtMessage::Choke)).await;
        return Ok(());
    }
    let mut block = vec![0u8; length as usize];
    file.seek(SeekFrom::Start(abs_off))
        .map_err(|e| CollabError::Io(format!("seek upload block: {e}")))?;
    file.read_exact(&mut block)
        .map_err(|e| CollabError::Io(format!("read upload block: {e}")))?;
    if matches!(
        tokio::time::timeout(
            io_timeout,
            write_bt_message(
                stream,
                &BtMessage::Piece {
                    index,
                    begin,
                    block,
                },
            ),
        )
        .await,
        Ok(Ok(()))
    ) {
        upload_budget.record_uploaded(u64::from(length));
    }
    Ok(())
}

/// Specification for one local file served by [`BtSeedServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtSeedFile {
    pub rel_path: String,
    pub byte_len: u64,
    pub pieces_root: Option<[u8; 32]>,
    pub piece_hashes: Vec<[u8; 32]>,
    pub source_path: PathBuf,
}

fn open_seed_source_readonly(
    path: &Path,
) -> Result<(std::fs::File, std::fs::Metadata), CollabError> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || path.to_string_lossy().chars().any(is_unsafe_path_char)
    {
        return Err(CollabError::Io(
            "seed source path is empty, traverses parent, or contains unsafe chars".to_owned(),
        ));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| CollabError::Io(format!("stat seed source: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CollabError::Io(
            "seed source must be a regular non-symlink file".to_owned(),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| CollabError::Io(format!("open seed source: {e}")))?;
    let fmeta = file
        .metadata()
        .map_err(|e| CollabError::Io(format!("fstat seed source: {e}")))?;
    if !fmeta.is_file() {
        return Err(CollabError::Io(
            "seed source must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(CollabError::Io(
                "seed source changed between stat and open".to_owned(),
            ));
        }
        if fmeta.nlink() != 1 {
            return Err(CollabError::Io(
                "seed source must not be a hardlink".to_owned(),
            ));
        }
    }
    Ok((file, fmeta))
}

impl BtSeedFile {
    /// Streams a regular non-symlink local file in `piece_length` chunks to compute its exact
    /// `BEP 52` `pieces_root` and piece-layer hashes.
    pub fn from_local_file(
        rel_path: impl Into<String>,
        source_path: PathBuf,
        piece_length: u32,
    ) -> Result<Self, CollabError> {
        let _ = bep52_piece_layer_index(piece_length)?;
        let clean_rel = validate_torrent_rel_path(&rel_path.into())?;
        let (mut file, meta) = open_seed_source_readonly(&source_path)?;
        let byte_len = meta.len();
        if byte_len == 0 {
            return Ok(Self {
                rel_path: clean_rel,
                byte_len: 0,
                pieces_root: None,
                piece_hashes: Vec::new(),
                source_path,
            });
        }
        let expected_pieces_u64 = byte_len.div_ceil(u64::from(piece_length));
        if expected_pieces_u64 > u64::from(MAX_BLOB_PIECE_COUNT) {
            return Err(CollabError::Transport(format!(
                "seed file piece count {expected_pieces_u64} exceeds {MAX_BLOB_PIECE_COUNT}"
            )));
        }
        let mut piece_hashes = Vec::with_capacity(expected_pieces_u64 as usize);
        let piece_leaves = bep52_piece_leaves(byte_len, piece_length);
        let mut chunk = vec![0u8; piece_length as usize];
        let mut total_read = 0u64;
        loop {
            let mut filled = 0usize;
            let hit_eof = loop {
                if filled == chunk.len() {
                    break false;
                }
                match file.read(&mut chunk[filled..]) {
                    Ok(0) => break true,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(CollabError::Io(format!("read seed source: {e}")));
                    }
                }
            };
            if filled > 0 {
                total_read = total_read.saturating_add(filled as u64);
                piece_hashes.push(compute_bep52_piece_hash(&chunk[..filled], piece_leaves));
            }
            if hit_eof {
                break;
            }
        }
        if total_read != byte_len {
            return Err(CollabError::Io(
                "seed source size changed while hashing".to_owned(),
            ));
        }
        let root =
            compute_bep52_merkle_root_from_pieces(&piece_hashes, &bep52_piece_pad(piece_length));
        Ok(Self {
            rel_path: clean_rel,
            byte_len,
            pieces_root: Some(root),
            piece_hashes,
            source_path,
        })
    }
}

/// Parsed `BEP 10` extension handshake subset needed for `BEP 9` `ut_metadata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtHandshake {
    pub ut_metadata_id: Option<u8>,
    pub metadata_size: Option<u64>,
}

/// Encodes a canonical `BEP 10` extension handshake advertising optional `ut_metadata` support.
pub fn encode_ext_handshake(ut_metadata_id: Option<u8>, metadata_size: Option<u64>) -> Vec<u8> {
    let mut m = BTreeMap::new();
    if let Some(id) = ut_metadata_id
        && id > 0
    {
        m.insert(b"ut_metadata".to_vec(), BencodeValue::Int(i64::from(id)));
    }
    let mut root = BTreeMap::new();
    root.insert(b"m".to_vec(), BencodeValue::Dict(m));
    if let Some(size) = metadata_size
        && let Ok(size_i) = i64::try_from(size)
    {
        root.insert(b"metadata_size".to_vec(), BencodeValue::Int(size_i));
    }
    encode_bencode(&BencodeValue::Dict(root))
}

/// Decodes a `BEP 10` extension handshake payload, validating `ut_metadata` ID and size bounds.
pub fn decode_ext_handshake(payload: &[u8]) -> Result<ExtHandshake, CollabError> {
    let BencodeValue::Dict(root) = decode_bencode(payload)? else {
        return Err(CollabError::Transport(
            "BEP 10 handshake must be a bencode dict".to_owned(),
        ));
    };
    let ut_metadata_id = match root.get(b"m".as_slice()) {
        Some(BencodeValue::Dict(m)) => match m.get(b"ut_metadata".as_slice()) {
            Some(BencodeValue::Int(0)) | None => None,
            Some(BencodeValue::Int(v)) if (1..=255).contains(v) => Some(*v as u8),
            Some(_) => {
                return Err(CollabError::Transport(
                    "invalid BEP 10 m.ut_metadata extension id".to_owned(),
                ));
            }
        },
        None => None,
        Some(_) => {
            return Err(CollabError::Transport(
                "BEP 10 handshake m field must be a dict".to_owned(),
            ));
        }
    };
    let metadata_size = match root.get(b"metadata_size".as_slice()) {
        None => None,
        Some(BencodeValue::Int(v)) if *v >= 0 => {
            let size = *v as u64;
            if size > MAX_UT_METADATA_BYTES as u64 {
                return Err(CollabError::Transport(format!(
                    "BEP 10 metadata_size {size} exceeds {MAX_UT_METADATA_BYTES}"
                )));
            }
            Some(size)
        }
        Some(_) => {
            return Err(CollabError::Transport(
                "invalid BEP 10 metadata_size".to_owned(),
            ));
        }
    };
    Ok(ExtHandshake {
        ut_metadata_id,
        metadata_size,
    })
}

/// `BEP 9` `ut_metadata` extension message variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UtMetadataMsg {
    Request {
        piece: u32,
    },
    Data {
        piece: u32,
        total_size: u64,
        data: Vec<u8>,
    },
    Reject {
        piece: u32,
    },
}

fn expected_ut_metadata_piece_len(piece: u32, total_size: u64) -> Result<usize, CollabError> {
    if total_size == 0 || total_size > MAX_UT_METADATA_BYTES as u64 {
        return Err(CollabError::Transport(format!(
            "BEP 9 total_size {total_size} outside 1..={MAX_UT_METADATA_BYTES}"
        )));
    }
    let offset = u64::from(piece).saturating_mul(UT_METADATA_PIECE_BYTES as u64);
    if offset >= total_size {
        return Err(CollabError::Transport(format!(
            "BEP 9 piece index {piece} past metadata total_size {total_size}"
        )));
    }
    Ok((total_size - offset).min(UT_METADATA_PIECE_BYTES as u64) as usize)
}

/// Encodes one `BEP 9` `ut_metadata` message with canonical bencode header.
pub fn encode_ut_metadata_msg(msg: &UtMetadataMsg) -> Result<Vec<u8>, CollabError> {
    let mut dict = BTreeMap::new();
    match msg {
        UtMetadataMsg::Request { piece } => {
            dict.insert(
                b"msg_type".to_vec(),
                BencodeValue::Int(UT_METADATA_MSG_REQUEST),
            );
            dict.insert(b"piece".to_vec(), BencodeValue::Int(i64::from(*piece)));
            Ok(encode_bencode(&BencodeValue::Dict(dict)))
        }
        UtMetadataMsg::Reject { piece } => {
            dict.insert(
                b"msg_type".to_vec(),
                BencodeValue::Int(UT_METADATA_MSG_REJECT),
            );
            dict.insert(b"piece".to_vec(), BencodeValue::Int(i64::from(*piece)));
            Ok(encode_bencode(&BencodeValue::Dict(dict)))
        }
        UtMetadataMsg::Data {
            piece,
            total_size,
            data,
        } => {
            let expected_len = expected_ut_metadata_piece_len(*piece, *total_size)?;
            if data.len() != expected_len {
                return Err(CollabError::Transport(format!(
                    "BEP 9 data length {} does not match expected {expected_len}",
                    data.len()
                )));
            }
            let total_i = i64::try_from(*total_size)
                .map_err(|_| CollabError::Transport("BEP 9 total_size exceeds i64".to_owned()))?;
            dict.insert(
                b"msg_type".to_vec(),
                BencodeValue::Int(UT_METADATA_MSG_DATA),
            );
            dict.insert(b"piece".to_vec(), BencodeValue::Int(i64::from(*piece)));
            dict.insert(b"total_size".to_vec(), BencodeValue::Int(total_i));
            let mut out = encode_bencode(&BencodeValue::Dict(dict));
            out.extend_from_slice(data);
            Ok(out)
        }
    }
}

/// Decodes one `BEP 9` `ut_metadata` message using prefix bencode decoding.
pub fn decode_ut_metadata_msg(payload: &[u8]) -> Result<UtMetadataMsg, CollabError> {
    let (val, consumed) = decode_bencode_prefix(payload)?;
    let BencodeValue::Dict(dict) = val else {
        return Err(CollabError::Transport(
            "BEP 9 header must be a bencode dict".to_owned(),
        ));
    };
    let msg_type = match dict.get(b"msg_type".as_slice()) {
        Some(BencodeValue::Int(v)) => *v,
        _ => {
            return Err(CollabError::Transport(
                "BEP 9 header missing integer msg_type".to_owned(),
            ));
        }
    };
    let piece = match dict.get(b"piece".as_slice()) {
        Some(BencodeValue::Int(v)) => u32::try_from(*v)
            .map_err(|_| CollabError::Transport("BEP 9 piece index out of u32 range".to_owned()))?,
        _ => {
            return Err(CollabError::Transport(
                "BEP 9 header missing integer piece".to_owned(),
            ));
        }
    };
    match msg_type {
        UT_METADATA_MSG_REQUEST => {
            if consumed != payload.len() {
                return Err(CollabError::Transport(
                    "trailing bytes after BEP 9 request".to_owned(),
                ));
            }
            Ok(UtMetadataMsg::Request { piece })
        }
        UT_METADATA_MSG_REJECT => {
            if consumed != payload.len() {
                return Err(CollabError::Transport(
                    "trailing bytes after BEP 9 reject".to_owned(),
                ));
            }
            Ok(UtMetadataMsg::Reject { piece })
        }
        UT_METADATA_MSG_DATA => {
            let total_size = match dict.get(b"total_size".as_slice()) {
                Some(BencodeValue::Int(v)) if *v > 0 => *v as u64,
                _ => {
                    return Err(CollabError::Transport(
                        "BEP 9 data header missing positive total_size".to_owned(),
                    ));
                }
            };
            let expected_len = expected_ut_metadata_piece_len(piece, total_size)?;
            let data = &payload[consumed..];
            if data.len() != expected_len {
                return Err(CollabError::Transport(format!(
                    "BEP 9 data length {} does not match expected {expected_len}",
                    data.len()
                )));
            }
            Ok(UtMetadataMsg::Data {
                piece,
                total_size,
                data: data.to_vec(),
            })
        }
        other => Err(CollabError::Transport(format!(
            "unsupported BEP 9 msg_type {other}"
        ))),
    }
}

/// Result of fetching and verifying a `BEP 52` `info` dict via `BEP 10`/`BEP 9` `ut_metadata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataFetchOutcome {
    pub raw_info: Vec<u8>,
    pub parsed: ParsedBep52Torrent,
    pub ssrf_blocks: u64,
    pub byzantine_metadata_drops: u64,
}

/// Fetches and SHA-256-verifies a `BEP 52` `info` dictionary from candidate peers via `BEP 10`
/// and `BEP 9` (`ut_metadata`) for bare `magnet:?xt=urn:btmh:1220...` discovery.
pub async fn fetch_bep52_metadata_from_peers(
    info_hash_v2: [u8; 32],
    peers: &[SocketAddr],
    config: &BtSessionConfig,
) -> Result<MetadataFetchOutcome, CollabError> {
    config.validate()?;
    let mut expected_trunc = [0u8; 20];
    expected_trunc.copy_from_slice(&info_hash_v2[..20]);
    let mut peer_id = [0u8; 20];
    peer_id[..8].copy_from_slice(b"-SRX001-");

    let mut ssrf_blocks = 0u64;
    let mut byzantine_metadata_drops = 0u64;

    for &addr in peers.iter().take(64) {
        if validate_peer_addr(addr, config).is_err() {
            ssrf_blocks = ssrf_blocks.saturating_add(1);
            continue;
        }
        let Ok(mut stream) = connect_peer_checked(addr, config).await else {
            continue;
        };
        let our_hs = BtHandshake::new_v2(info_hash_v2, peer_id);
        if !matches!(
            tokio::time::timeout(config.io_timeout, stream.write_all(&our_hs.encode())).await,
            Ok(Ok(()))
        ) {
            let _ = stream.shutdown().await;
            continue;
        }
        let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
        if !matches!(
            tokio::time::timeout(config.io_timeout, stream.read_exact(&mut hs_buf)).await,
            Ok(Ok(_))
        ) {
            let _ = stream.shutdown().await;
            continue;
        }
        let Ok(remote_hs) = BtHandshake::decode(&hs_buf) else {
            let _ = stream.shutdown().await;
            continue;
        };
        if !remote_hs.supports_v2()
            || !remote_hs.supports_ext()
            || !bool::from(remote_hs.info_hash_v2_trunc.ct_eq(&expected_trunc))
        {
            let _ = stream.shutdown().await;
            continue;
        }

        let our_ext_hs = BtMessage::Extended {
            ext_id: 0,
            payload: encode_ext_handshake(Some(UT_METADATA_EXT_ID), None),
        };
        if !matches!(
            tokio::time::timeout(
                config.io_timeout,
                write_bt_message(&mut stream, &our_ext_hs)
            )
            .await,
            Ok(Ok(()))
        ) {
            let _ = stream.shutdown().await;
            continue;
        }

        let mut peer_ext: Option<ExtHandshake> = None;
        for _ in 0..16 {
            let msg = tokio::time::timeout(config.io_timeout, read_bt_message(&mut stream)).await;
            match msg {
                Ok(Ok(BtMessage::Extended { ext_id: 0, payload })) => {
                    if let Ok(hs) = decode_ext_handshake(&payload) {
                        peer_ext = Some(hs);
                    }
                    break;
                }
                Ok(Ok(BtMessage::KeepAlive))
                | Ok(Ok(BtMessage::Bitfield(_)))
                | Ok(Ok(BtMessage::Have { .. }))
                | Ok(Ok(BtMessage::Choke))
                | Ok(Ok(BtMessage::Unchoke)) => continue,
                _ => break,
            }
        }
        let Some(ExtHandshake {
            ut_metadata_id: Some(peer_ut_id),
            metadata_size: Some(metadata_size),
        }) = peer_ext
        else {
            let _ = stream.shutdown().await;
            continue;
        };
        if peer_ut_id == 0 || metadata_size == 0 || metadata_size > MAX_UT_METADATA_BYTES as u64 {
            let _ = stream.shutdown().await;
            continue;
        }

        let piece_count = metadata_size.div_ceil(UT_METADATA_PIECE_BYTES as u64) as u32;
        let mut assembled = Vec::with_capacity(metadata_size as usize);
        let mut peer_failed = false;

        for piece in 0..piece_count {
            let Ok(req_payload) = encode_ut_metadata_msg(&UtMetadataMsg::Request { piece }) else {
                peer_failed = true;
                break;
            };
            let req_msg = BtMessage::Extended {
                ext_id: peer_ut_id,
                payload: req_payload,
            };
            if !matches!(
                tokio::time::timeout(config.io_timeout, write_bt_message(&mut stream, &req_msg))
                    .await,
                Ok(Ok(()))
            ) {
                peer_failed = true;
                break;
            }
            let mut got_piece = false;
            for _ in 0..16 {
                let msg =
                    tokio::time::timeout(config.io_timeout, read_bt_message(&mut stream)).await;
                match msg {
                    Ok(Ok(BtMessage::Extended { ext_id, payload }))
                        if ext_id == UT_METADATA_EXT_ID =>
                    {
                        match decode_ut_metadata_msg(&payload) {
                            Ok(UtMetadataMsg::Data {
                                piece: resp_piece,
                                total_size,
                                data,
                            }) if resp_piece == piece && total_size == metadata_size => {
                                assembled.extend_from_slice(&data);
                                got_piece = true;
                            }
                            _ => {
                                peer_failed = true;
                            }
                        }
                        break;
                    }
                    Ok(Ok(BtMessage::KeepAlive))
                    | Ok(Ok(BtMessage::Bitfield(_)))
                    | Ok(Ok(BtMessage::Have { .. }))
                    | Ok(Ok(BtMessage::Choke))
                    | Ok(Ok(BtMessage::Unchoke)) => continue,
                    _ => {
                        peer_failed = true;
                        break;
                    }
                }
            }
            if peer_failed || !got_piece {
                peer_failed = true;
                break;
            }
        }

        let _ = stream.shutdown().await;
        if peer_failed || assembled.len() != metadata_size as usize {
            continue;
        }
        let actual_hash: [u8; 32] = Sha256::digest(&assembled).into();
        if !bool::from(actual_hash.ct_eq(&info_hash_v2)) {
            byzantine_metadata_drops = byzantine_metadata_drops.saturating_add(1);
            continue;
        }
        let Ok(parsed) = parse_bep52_info_dict(&assembled) else {
            byzantine_metadata_drops = byzantine_metadata_drops.saturating_add(1);
            continue;
        };
        if !bool::from(parsed.btmh_sha256.ct_eq(&info_hash_v2)) {
            byzantine_metadata_drops = byzantine_metadata_drops.saturating_add(1);
            continue;
        }
        return Ok(MetadataFetchOutcome {
            raw_info: assembled,
            parsed,
            ssrf_blocks,
            byzantine_metadata_drops,
        });
    }

    Err(CollabError::Transport(
        "failed to fetch verified BEP 52 metadata via ut_metadata".to_owned(),
    ))
}

const MAX_BT_SEED_CONCURRENT_PEERS: usize = 256;
const MAX_BT_SEED_MESSAGES_PER_PEER: usize = 65_536;
const MAX_BT_SEED_IO_TIMEOUT: Duration = Duration::from_secs(300);

/// Bounds and timeouts for [`BtSeedServer::serve_listener`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtSeedConfig {
    pub io_timeout: Duration,
    pub max_peers: usize,
    pub max_concurrent_peers: usize,
    pub max_messages_per_peer: usize,
}

impl BtSeedConfig {
    /// Validates timeout and concurrency bounds before starting a seeder listener.
    pub fn validate(&self) -> Result<(), CollabError> {
        if self.io_timeout.is_zero() || self.io_timeout > MAX_BT_SEED_IO_TIMEOUT {
            return Err(CollabError::Transport(format!(
                "seed io_timeout must be within 1ns..={}s",
                MAX_BT_SEED_IO_TIMEOUT.as_secs()
            )));
        }
        if self.max_peers == 0 {
            return Err(CollabError::Transport(
                "seed max_peers must be >= 1".to_owned(),
            ));
        }
        if self.max_concurrent_peers == 0
            || self.max_concurrent_peers > MAX_BT_SEED_CONCURRENT_PEERS
        {
            return Err(CollabError::Transport(format!(
                "seed max_concurrent_peers must be within 1..={MAX_BT_SEED_CONCURRENT_PEERS}"
            )));
        }
        if self.max_messages_per_peer == 0
            || self.max_messages_per_peer > MAX_BT_SEED_MESSAGES_PER_PEER
        {
            return Err(CollabError::Transport(format!(
                "seed max_messages_per_peer must be within 1..={MAX_BT_SEED_MESSAGES_PER_PEER}"
            )));
        }
        Ok(())
    }
}

impl Default for BtSeedConfig {
    fn default() -> Self {
        Self {
            io_timeout: Duration::from_secs(15),
            max_peers: 64,
            max_concurrent_peers: 8,
            max_messages_per_peer: 4_096,
        }
    }
}

/// Aggregate counters returned by [`BtSeedServer::serve_listener`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BtSeedStats {
    pub peers_served: u64,
    pub bytes_uploaded: u64,
    pub hash_requests_served: u64,
    pub hash_requests_rejected: u64,
    pub invalid_requests_choked: u64,
    pub metadata_pieces_served: u64,
    pub metadata_requests_rejected: u64,
}

struct IndexedSeedFile {
    start_piece: u32,
    piece_count: u32,
    byte_len: u64,
    pieces_root: [u8; 32],
    piece_hashes: Vec<[u8; 32]>,
    source_path: PathBuf,
    #[cfg(unix)]
    expected_dev_ino: (u64, u64),
}

/// Clean-room pure-Rust `BEP 52` peer-wire seeder supporting single-file and multi-file
/// piece-aligned torrents plus dynamic `HashRequest` / `Hashes` (`proof_layers`) and optional
/// `BEP 10`/`BEP 9` `ut_metadata` responses.
pub struct BtSeedServer {
    info_hash_v2: [u8; 32],
    piece_length: u32,
    base_layer: u32,
    total_pieces: u32,
    files: Vec<IndexedSeedFile>,
    raw_info_dict: Option<Vec<u8>>,
}

impl BtSeedServer {
    /// Validates all file entries, piece layers, and source file paths and constructs a seeder.
    pub fn new(
        info_hash_v2: [u8; 32],
        piece_length: u32,
        files: Vec<BtSeedFile>,
    ) -> Result<Self, CollabError> {
        let base_layer = bep52_piece_layer_index(piece_length)?;
        if files.is_empty() || files.len() > MAX_BLOB_FILE_COUNT as usize {
            return Err(CollabError::Transport(format!(
                "seed file count {} outside 1..={MAX_BLOB_FILE_COUNT}",
                files.len()
            )));
        }
        let entries: Vec<Bep52FileEntry> = files
            .iter()
            .map(|f| Bep52FileEntry {
                rel_path: f.rel_path.clone(),
                byte_len: f.byte_len,
                pieces_root: f.pieces_root,
            })
            .collect();
        validate_file_list_collisions(&entries)?;

        let mut indexed = Vec::with_capacity(files.len());
        let mut cursor = 0u32;
        for f in files {
            let (file, meta) = open_seed_source_readonly(&f.source_path)?;
            drop(file);
            #[cfg(unix)]
            let expected_dev_ino = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino())
            };
            if meta.len() != f.byte_len {
                return Err(CollabError::Io(format!(
                    "seed source '{}' length mismatch ({} != {})",
                    f.rel_path,
                    meta.len(),
                    f.byte_len
                )));
            }
            if f.byte_len == 0 {
                if f.pieces_root.is_some() || !f.piece_hashes.is_empty() {
                    return Err(CollabError::Transport(format!(
                        "empty seed file '{}' must not carry pieces_root or hashes",
                        f.rel_path
                    )));
                }
                continue;
            }
            let Some(root) = f.pieces_root else {
                return Err(CollabError::Transport(format!(
                    "non-empty seed file '{}' missing pieces_root",
                    f.rel_path
                )));
            };
            let count_u64 = f.byte_len.div_ceil(u64::from(piece_length));
            if u64::from(cursor).saturating_add(count_u64) > u64::from(MAX_BLOB_PIECE_COUNT) {
                return Err(CollabError::Transport(format!(
                    "seed total piece count exceeds {MAX_BLOB_PIECE_COUNT}"
                )));
            }
            let count_usize = usize::try_from(count_u64)
                .map_err(|_| CollabError::Transport("seed piece count overflow".to_owned()))?;
            verify_bep52_piece_layer(root, &f.piece_hashes, count_usize, piece_length)?;
            let piece_count = count_u64 as u32;
            indexed.push(IndexedSeedFile {
                start_piece: cursor,
                piece_count,
                byte_len: f.byte_len,
                pieces_root: root,
                piece_hashes: f.piece_hashes,
                source_path: f.source_path,
                #[cfg(unix)]
                expected_dev_ino,
            });
            cursor = cursor
                .checked_add(piece_count)
                .ok_or_else(|| CollabError::Transport("seed piece index overflow".to_owned()))?;
        }

        Ok(Self {
            info_hash_v2,
            piece_length,
            base_layer,
            total_pieces: cursor,
            files: indexed,
            raw_info_dict: None,
        })
    }

    /// Attaches canonically encoded `BEP 52` `info` dict bytes to enable `BEP 9` `ut_metadata`
    /// serving after verifying `SHA-256(raw_info) == info_hash_v2`.
    pub fn with_raw_info_dict(mut self, raw_info: Vec<u8>) -> Result<Self, CollabError> {
        if raw_info.is_empty() || raw_info.len() > MAX_UT_METADATA_BYTES {
            return Err(CollabError::Transport(format!(
                "raw info dict length {} outside 1..={MAX_UT_METADATA_BYTES}",
                raw_info.len()
            )));
        }
        let actual_hash: [u8; 32] = Sha256::digest(&raw_info).into();
        if !bool::from(actual_hash.ct_eq(&self.info_hash_v2)) {
            return Err(CollabError::Transport(
                "raw info dict SHA-256 does not match info_hash_v2".to_owned(),
            ));
        }
        let _ = parse_bep52_info_dict(&raw_info)?;
        self.raw_info_dict = Some(raw_info);
        Ok(self)
    }

    /// Serves one `BEP 9` `ut_metadata` piece request or returns `Reject` when unavailable.
    pub fn handle_ut_metadata_request(&self, piece: u32) -> UtMetadataMsg {
        let Some(raw) = &self.raw_info_dict else {
            return UtMetadataMsg::Reject { piece };
        };
        let total_size = raw.len() as u64;
        let Ok(expected_len) = expected_ut_metadata_piece_len(piece, total_size) else {
            return UtMetadataMsg::Reject { piece };
        };
        let start = (piece as usize).saturating_mul(UT_METADATA_PIECE_BYTES);
        let end = start.saturating_add(expected_len);
        let Some(slice) = raw.get(start..end) else {
            return UtMetadataMsg::Reject { piece };
        };
        UtMetadataMsg::Data {
            piece,
            total_size,
            data: slice.to_vec(),
        }
    }

    /// Returns the MSB-first BitTorrent `Bitfield` advertising all complete pieces.
    pub fn bitfield(&self) -> Vec<u8> {
        let count = self.total_pieces as usize;
        let byte_len = count.div_ceil(8);
        let mut bits = vec![0xFFu8; byte_len];
        let rem = count % 8;
        if rem != 0
            && let Some(last) = bits.last_mut()
        {
            *last = 0xFFu8 << (8 - rem);
        }
        bits
    }

    /// Builds a `BEP 52` `Hashes` or `HashReject` response for one `HashRequest`.
    pub fn handle_hash_request(
        &self,
        pieces_root: [u8; 32],
        base_layer: u32,
        index: u32,
        length: u32,
        proof_layers: u32,
    ) -> BtMessage {
        let reject = || BtMessage::HashReject {
            pieces_root,
            base_layer,
            index,
            length,
            proof_layers,
        };
        if base_layer != self.base_layer
            || length == 0
            || !length.is_power_of_two()
            || (length as usize) > BEP52_MAX_HASH_REQUEST_LEN
            || !index.is_multiple_of(length)
        {
            return reject();
        }
        let Some(file) = self
            .files
            .iter()
            .find(|f| bool::from(f.pieces_root.ct_eq(&pieces_root)))
        else {
            return reject();
        };
        let piece_count = file.piece_hashes.len();
        let idx_usize = index as usize;
        let len_usize = length as usize;
        if piece_count == 0 || idx_usize >= piece_count {
            return reject();
        }
        let Some(tree_leaves) = piece_count.checked_next_power_of_two() else {
            return reject();
        };
        if len_usize > tree_leaves {
            return reject();
        }
        let Ok((expected_proof, _)) = bep52_hash_request_proof_layers(tree_leaves, len_usize)
        else {
            return reject();
        };
        if proof_layers != expected_proof {
            return reject();
        }
        let Ok(proof) =
            build_bep52_merkle_proof(&file.piece_hashes, idx_usize, len_usize, self.piece_length)
        else {
            return reject();
        };
        if 49usize.saturating_add(len_usize.saturating_add(proof.len()).saturating_mul(32))
            > MAX_BT_MESSAGE_BYTES
        {
            return reject();
        }
        let pad = bep52_piece_pad(self.piece_length);
        let mut hashes = Vec::with_capacity(len_usize.saturating_add(proof.len()));
        for i in 0..len_usize {
            let pos = idx_usize.saturating_add(i);
            hashes.push(if pos < piece_count {
                file.piece_hashes[pos]
            } else {
                pad
            });
        }
        hashes.extend(proof);
        BtMessage::Hashes {
            pieces_root,
            base_layer,
            index,
            length,
            proof_layers,
            hashes,
        }
    }

    /// Reads one verified block belonging to `wire_index`, rejecting cross-file and past-EOF
    /// requests.
    pub fn read_piece_block(
        &self,
        wire_index: u32,
        begin: u32,
        length: u32,
    ) -> Result<Vec<u8>, CollabError> {
        if length == 0
            || (length as usize) > BEP52_BLOCK_BYTES * 4
            || u64::from(begin).saturating_add(u64::from(length)) > u64::from(self.piece_length)
        {
            return Err(CollabError::Transport(
                "invalid block bounds in Request".to_owned(),
            ));
        }
        let file = self
            .files
            .iter()
            .find(|f| {
                wire_index >= f.start_piece
                    && wire_index < f.start_piece.saturating_add(f.piece_count)
            })
            .ok_or_else(|| {
                CollabError::Transport("requested piece index out of range".to_owned())
            })?;
        let local_idx = wire_index - file.start_piece;
        let abs_off = u64::from(local_idx)
            .saturating_mul(u64::from(self.piece_length))
            .saturating_add(u64::from(begin));
        if abs_off.saturating_add(u64::from(length)) > file.byte_len {
            return Err(CollabError::Transport(
                "requested block extends past file boundary".to_owned(),
            ));
        }
        let (mut fh, meta) = open_seed_source_readonly(&file.source_path)?;
        if meta.len() != file.byte_len {
            return Err(CollabError::Io(
                "seed source length changed after initialization".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (meta.dev(), meta.ino()) != file.expected_dev_ino {
                return Err(CollabError::Io(
                    "seed source identity changed after initialization".to_owned(),
                ));
            }
        }
        fh.seek(SeekFrom::Start(abs_off))
            .map_err(|e| CollabError::Io(format!("seek seed block: {e}")))?;
        let mut block = vec![0u8; length as usize];
        fh.read_exact(&mut block)
            .map_err(|e| CollabError::Io(format!("read seed block: {e}")))?;
        Ok(block)
    }

    /// Accepts and serves bounded concurrent `BEP 52` peers until `max_peers` is reached or
    /// `shutdown` transitions to `true`.
    pub async fn serve_listener(
        self: std::sync::Arc<Self>,
        listener: tokio::net::TcpListener,
        config: BtSeedConfig,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<BtSeedStats, CollabError> {
        config.validate()?;
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(config.max_concurrent_peers));
        let mut tasks = tokio::task::JoinSet::new();
        let mut accepted = 0usize;

        while accepted < config.max_peers && !*shutdown.borrow() {
            let accept_res = tokio::select! {
                _ = shutdown.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, _addr)) = accept_res else {
                continue;
            };
            let Ok(permit) = std::sync::Arc::clone(&sem).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            accepted = accepted.saturating_add(1);
            let server = std::sync::Arc::clone(&self);
            let cfg = config.clone();
            let rx = shutdown.clone();
            tasks.spawn(async move {
                let _permit = permit;
                server.serve_one_peer(stream, &cfg, rx).await
            });
        }

        let mut total = BtSeedStats::default();
        while let Some(joined) = tasks.join_next().await {
            if let Ok(stats) = joined {
                total.peers_served = total.peers_served.saturating_add(stats.peers_served);
                total.bytes_uploaded = total.bytes_uploaded.saturating_add(stats.bytes_uploaded);
                total.hash_requests_served = total
                    .hash_requests_served
                    .saturating_add(stats.hash_requests_served);
                total.hash_requests_rejected = total
                    .hash_requests_rejected
                    .saturating_add(stats.hash_requests_rejected);
                total.invalid_requests_choked = total
                    .invalid_requests_choked
                    .saturating_add(stats.invalid_requests_choked);
                total.metadata_pieces_served = total
                    .metadata_pieces_served
                    .saturating_add(stats.metadata_pieces_served);
                total.metadata_requests_rejected = total
                    .metadata_requests_rejected
                    .saturating_add(stats.metadata_requests_rejected);
            }
        }
        Ok(total)
    }

    async fn serve_one_peer(
        &self,
        mut stream: TcpStream,
        config: &BtSeedConfig,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> BtSeedStats {
        let mut stats = BtSeedStats::default();
        let mut hs_buf = [0u8; BT_HANDSHAKE_LEN];
        let hs_res = tokio::select! {
            _ = shutdown.changed() => return stats,
            res = tokio::time::timeout(config.io_timeout, stream.read_exact(&mut hs_buf)) => res,
        };
        if !matches!(hs_res, Ok(Ok(_))) {
            let _ = stream.shutdown().await;
            return stats;
        }
        let Ok(remote_hs) = BtHandshake::decode(&hs_buf) else {
            let _ = stream.shutdown().await;
            return stats;
        };
        let mut expected_trunc = [0u8; 20];
        expected_trunc.copy_from_slice(&self.info_hash_v2[..20]);
        if !remote_hs.supports_v2()
            || !bool::from(remote_hs.info_hash_v2_trunc.ct_eq(&expected_trunc))
        {
            let _ = stream.shutdown().await;
            return stats;
        }

        let mut peer_id = [0u8; 20];
        peer_id[..8].copy_from_slice(b"-SRX001-");
        let our_hs = BtHandshake::new_v2(self.info_hash_v2, peer_id);
        if !matches!(
            tokio::time::timeout(config.io_timeout, stream.write_all(&our_hs.encode())).await,
            Ok(Ok(()))
        ) {
            let _ = stream.shutdown().await;
            return stats;
        }
        if !matches!(
            tokio::time::timeout(
                config.io_timeout,
                write_bt_message(&mut stream, &BtMessage::Bitfield(self.bitfield())),
            )
            .await,
            Ok(Ok(()))
        ) {
            let _ = stream.shutdown().await;
            return stats;
        }
        if remote_hs.supports_ext()
            && let Some(raw_info) = &self.raw_info_dict
        {
            let ext_hs = BtMessage::Extended {
                ext_id: 0,
                payload: encode_ext_handshake(
                    Some(UT_METADATA_EXT_ID),
                    Some(raw_info.len() as u64),
                ),
            };
            if !matches!(
                tokio::time::timeout(config.io_timeout, write_bt_message(&mut stream, &ext_hs))
                    .await,
                Ok(Ok(()))
            ) {
                let _ = stream.shutdown().await;
                return stats;
            }
        }

        stats.peers_served = 1;
        let mut unchoked = false;
        let mut peer_ut_metadata_id: Option<u8> = None;
        for _ in 0..config.max_messages_per_peer {
            if *shutdown.borrow() {
                break;
            }
            let msg = tokio::select! {
                _ = shutdown.changed() => break,
                res = tokio::time::timeout(config.io_timeout, read_bt_message(&mut stream)) => res,
            };
            match msg {
                Ok(Ok(BtMessage::Interested)) => {
                    unchoked = true;
                    if !matches!(
                        tokio::time::timeout(
                            config.io_timeout,
                            write_bt_message(&mut stream, &BtMessage::Unchoke),
                        )
                        .await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
                Ok(Ok(BtMessage::NotInterested)) => {
                    unchoked = false;
                }
                Ok(Ok(BtMessage::HashRequest {
                    pieces_root,
                    base_layer,
                    index,
                    length,
                    proof_layers,
                })) => {
                    let reply = self.handle_hash_request(
                        pieces_root,
                        base_layer,
                        index,
                        length,
                        proof_layers,
                    );
                    if matches!(reply, BtMessage::Hashes { .. }) {
                        stats.hash_requests_served = stats.hash_requests_served.saturating_add(1);
                    } else {
                        stats.hash_requests_rejected =
                            stats.hash_requests_rejected.saturating_add(1);
                    }
                    if !matches!(
                        tokio::time::timeout(
                            config.io_timeout,
                            write_bt_message(&mut stream, &reply)
                        )
                        .await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
                Ok(Ok(BtMessage::Request {
                    index,
                    begin,
                    length,
                })) => {
                    if !unchoked {
                        stats.invalid_requests_choked =
                            stats.invalid_requests_choked.saturating_add(1);
                        let _ = tokio::time::timeout(
                            config.io_timeout,
                            write_bt_message(&mut stream, &BtMessage::Choke),
                        )
                        .await;
                        continue;
                    }
                    match self.read_piece_block(index, begin, length) {
                        Ok(block) => {
                            let len_u64 = block.len() as u64;
                            if !matches!(
                                tokio::time::timeout(
                                    config.io_timeout,
                                    write_bt_message(
                                        &mut stream,
                                        &BtMessage::Piece {
                                            index,
                                            begin,
                                            block,
                                        },
                                    ),
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                break;
                            }
                            stats.bytes_uploaded = stats.bytes_uploaded.saturating_add(len_u64);
                        }
                        Err(_) => {
                            stats.invalid_requests_choked =
                                stats.invalid_requests_choked.saturating_add(1);
                            let _ = tokio::time::timeout(
                                config.io_timeout,
                                write_bt_message(&mut stream, &BtMessage::Choke),
                            )
                            .await;
                        }
                    }
                }
                Ok(Ok(BtMessage::Extended { ext_id: 0, payload })) => {
                    if let Ok(hs) = decode_ext_handshake(&payload) {
                        peer_ut_metadata_id = hs.ut_metadata_id.filter(|&id| id != 0);
                    }
                }
                Ok(Ok(BtMessage::Extended { ext_id, payload })) if ext_id == UT_METADATA_EXT_ID => {
                    if let Ok(UtMetadataMsg::Request { piece }) = decode_ut_metadata_msg(&payload)
                        && let Some(peer_id) = peer_ut_metadata_id
                    {
                        let reply = self.handle_ut_metadata_request(piece);
                        if matches!(reply, UtMetadataMsg::Data { .. }) {
                            stats.metadata_pieces_served =
                                stats.metadata_pieces_served.saturating_add(1);
                        } else {
                            stats.metadata_requests_rejected =
                                stats.metadata_requests_rejected.saturating_add(1);
                        }
                        if let Ok(reply_payload) = encode_ut_metadata_msg(&reply)
                            && !matches!(
                                tokio::time::timeout(
                                    config.io_timeout,
                                    write_bt_message(
                                        &mut stream,
                                        &BtMessage::Extended {
                                            ext_id: peer_id,
                                            payload: reply_payload,
                                        },
                                    ),
                                )
                                .await,
                                Ok(Ok(()))
                            )
                        {
                            break;
                        }
                    }
                }
                Ok(Ok(BtMessage::Extended { .. })) => continue,
                Ok(Ok(BtMessage::KeepAlive))
                | Ok(Ok(BtMessage::Have { .. }))
                | Ok(Ok(BtMessage::Cancel { .. }))
                | Ok(Ok(BtMessage::Bitfield(_)))
                | Ok(Ok(BtMessage::Choke))
                | Ok(Ok(BtMessage::Unchoke)) => continue,
                Ok(Ok(_)) | Ok(Err(_)) | Err(_) => break,
            }
        }
        let _ = stream.shutdown().await;
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-bt-unit-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        dir
    }

    #[tokio::test]
    async fn read_bt_message_reads_incrementally_and_rejects_truncated_large_frame() {
        // Advertise 2 MiB frame with only 8 bytes present -> must error without hanging or OOM.
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&(MAX_BT_MESSAGE_BYTES as u32).to_be_bytes());
        truncated.extend_from_slice(&[7, 0, 0, 0, 0, 0, 0, 0]);
        let mut cursor = Cursor::new(truncated);
        assert!(read_bt_message(&mut cursor).await.is_err());

        // Valid multi-chunk (> 64 KiB) Piece message round-trips intact.
        let block = vec![0x5Au8; BT_READ_CHUNK_BYTES + 1234];
        let msg = BtMessage::Piece {
            index: 2,
            begin: 0,
            block: block.clone(),
        };
        let mut wire = Vec::new();
        write_bt_message(&mut wire, &msg)
            .await
            .unwrap_or_else(|e| panic!("write_bt_message: {e}"));
        let mut reader = Cursor::new(wire);
        let decoded = read_bt_message(&mut reader)
            .await
            .unwrap_or_else(|e| panic!("read_bt_message: {e}"));
        assert_eq!(decoded, msg);
    }

    #[tokio::test]
    async fn fetch_file_to_staging_slot_rejects_traversal_unsafe_chars_symlinks_and_hardlinks() {
        let dir = test_temp_dir("slot");
        let cfg = BtSessionConfig {
            allow_loopback_for_tests: true,
            ..BtSessionConfig::default()
        };
        let root = [0u8; 32];

        // Traversal and unsafe chars rejected.
        assert!(
            BtLeechClient::fetch_file_to_staging_slot(
                root,
                &[],
                0,
                BEP52_BLOCK_BYTES as u32,
                &[],
                &dir.join("../escape.bin"),
                &cfg,
            )
            .await
            .is_err()
        );
        assert!(
            BtLeechClient::fetch_file_to_staging_slot(
                root,
                &[],
                0,
                BEP52_BLOCK_BYTES as u32,
                &[],
                &dir.join("bad\u{202E}slot.bin"),
                &cfg,
            )
            .await
            .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_dir = dir.join("real");
            fs::create_dir_all(&real_dir).unwrap_or_else(|e| panic!("mkdir real: {e}"));
            let real_file = real_dir.join("target.bin");
            fs::write(&real_file, b"").unwrap_or_else(|e| panic!("write target: {e}"));

            let link_file = dir.join("link.bin");
            symlink(&real_file, &link_file).unwrap_or_else(|e| panic!("symlink file: {e}"));
            assert!(
                BtLeechClient::fetch_file_to_staging_slot(
                    root,
                    &[],
                    0,
                    BEP52_BLOCK_BYTES as u32,
                    &[],
                    &link_file,
                    &cfg,
                )
                .await
                .is_err()
            );

            let link_dir = dir.join("linkdir");
            symlink(&real_dir, &link_dir).unwrap_or_else(|e| panic!("symlink dir: {e}"));
            assert!(
                BtLeechClient::fetch_file_to_staging_slot(
                    root,
                    &[],
                    0,
                    BEP52_BLOCK_BYTES as u32,
                    &[],
                    &link_dir.join("out.bin"),
                    &cfg,
                )
                .await
                .is_err()
            );

            let hard = dir.join("hard.bin");
            fs::hard_link(&real_file, &hard).unwrap_or_else(|e| panic!("hard_link: {e}"));
            assert!(
                BtLeechClient::fetch_file_to_staging_slot(
                    root,
                    &[],
                    0,
                    BEP52_BLOCK_BYTES as u32,
                    &[],
                    &hard,
                    &cfg,
                )
                .await
                .is_err()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bt_seed_config_validate_and_source_identity_pinning() {
        let base = BtSeedConfig::default();
        assert!(base.validate().is_ok());

        for bad in [
            BtSeedConfig {
                io_timeout: Duration::ZERO,
                ..base.clone()
            },
            BtSeedConfig {
                io_timeout: Duration::from_secs(301),
                ..base.clone()
            },
            BtSeedConfig {
                max_peers: 0,
                ..base.clone()
            },
            BtSeedConfig {
                max_concurrent_peers: 0,
                ..base.clone()
            },
            BtSeedConfig {
                max_concurrent_peers: 257,
                ..base.clone()
            },
            BtSeedConfig {
                max_messages_per_peer: 0,
                ..base.clone()
            },
            BtSeedConfig {
                max_messages_per_peer: 65_537,
                ..base
            },
        ] {
            assert!(bad.validate().is_err());
        }

        let dir = test_temp_dir("seed-pin");
        let src = dir.join("payload.bin");
        let data = vec![0x42u8; BEP52_BLOCK_BYTES];
        fs::write(&src, &data).unwrap_or_else(|e| panic!("write: {e}"));
        let sf = BtSeedFile::from_local_file("payload.bin", src.clone(), BEP52_BLOCK_BYTES as u32)
            .unwrap_or_else(|e| panic!("from_local_file: {e}"));
        let srv = BtSeedServer::new([0x11u8; 32], BEP52_BLOCK_BYTES as u32, vec![sf])
            .unwrap_or_else(|e| panic!("BtSeedServer::new: {e}"));
        assert!(srv.read_piece_block(0, 0, 16).is_ok());

        // Truncated/resized file is rejected.
        fs::write(&src, &data[..data.len() - 1]).unwrap_or_else(|e| panic!("truncate: {e}"));
        assert!(srv.read_piece_block(0, 0, 16).is_err());

        // Atomically replaced file with same size but new inode is rejected on Unix.
        #[cfg(unix)]
        {
            let replacement = dir.join("replacement.bin");
            fs::write(&replacement, &data).unwrap_or_else(|e| panic!("write repl: {e}"));
            fs::rename(&replacement, &src).unwrap_or_else(|e| panic!("rename repl: {e}"));
            assert!(srv.read_piece_block(0, 0, 16).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bep52_hash_request_proof_layers_count_omitted_layers() {
        // (tree_leaves, length) -> (wire proof_layers, uncle hashes in the reply).
        let table: [(usize, usize, u32, usize); 8] = [
            (2, 2, 0, 0),
            (4, 2, 1, 1),
            (8, 2, 2, 2),
            (8, 4, 2, 1),
            (8, 8, 2, 0),
            (1024, 2, 9, 9),
            (1024, 512, 9, 1),
            (
                MAX_BLOB_PIECE_COUNT as usize,
                BEP52_MAX_HASH_REQUEST_LEN,
                17,
                9,
            ),
        ];
        for (tree_leaves, length, proof_layers, uncles) in table {
            let got = bep52_hash_request_proof_layers(tree_leaves, length)
                .unwrap_or_else(|e| panic!("proof layers ({tree_leaves}, {length}): {e}"));
            assert_eq!(
                got,
                (proof_layers, uncles),
                "tree_leaves={tree_leaves} length={length}"
            );
        }
        for (tree_leaves, length) in [(0, 2), (1, 2), (3, 2), (8, 0), (8, 1), (8, 3), (8, 16)] {
            assert!(
                bep52_hash_request_proof_layers(tree_leaves, length).is_err(),
                "tree_leaves={tree_leaves} length={length}"
            );
        }

        // 1,024 pieces with the default 512-hash chunk: the seeder sends one uncle hash and the
        // client verifies it against the root.
        let piece_hashes: Vec<[u8; 32]> = (0..1024u32)
            .map(|i| {
                let mut hash = [0u8; 32];
                hash[..4].copy_from_slice(&i.to_be_bytes());
                hash
            })
            .collect();
        let piece_len = MIN_BLOB_PIECE_LENGTH;
        let root =
            compute_bep52_merkle_root_from_pieces(&piece_hashes, &bep52_piece_pad(piece_len));
        let proof = build_bep52_merkle_proof(&piece_hashes, 512, 512, piece_len)
            .unwrap_or_else(|e| panic!("build_bep52_merkle_proof: {e}"));
        assert_eq!(proof.len(), 1);
        verify_bep52_hash_chunk_proof(
            root,
            1024,
            512,
            512,
            &piece_hashes[512..],
            &proof,
            piece_len,
        )
        .unwrap_or_else(|e| panic!("verify_bep52_hash_chunk_proof: {e}"));
    }

    #[test]
    fn bep52_chunk_proofs_round_trip_short_last_piece_with_zero_subtree_pad() {
        // 32 KiB pieces and a 5-piece file with a one-block last piece: 8 tree leaves, 3 pads.
        let piece_len = 2 * BEP52_BLOCK_BYTES as u32;
        let file_len = 4 * piece_len as usize + BEP52_BLOCK_BYTES;
        let bytes: Vec<u8> = (0..file_len).map(|i| ((i * 13 + 5) % 251) as u8).collect();
        let (root, hashes) =
            match crate::bencode::compute_bep52_file_piece_hashes(&bytes, piece_len) {
                Ok((Some(root), hashes)) => (root, hashes),
                other => panic!("compute_bep52_file_piece_hashes: {other:?}"),
            };
        assert_eq!(hashes.len(), 5);
        // Spec reference: 9 block hashes and 7 zero leaves form a 16-leaf tree.
        let mut level: Vec<[u8; 32]> = bytes
            .chunks(BEP52_BLOCK_BYTES)
            .map(|block| Sha256::digest(block).into())
            .collect();
        level.resize(16, [0u8; 32]);
        while level.len() > 1 {
            level = level
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| bep52_sha256_pair(&pair[0], &pair[1]))
                .collect();
        }
        assert_eq!([root], level.as_slice());
        let pad = bep52_piece_pad(piece_len);
        assert_eq!(pad, bep52_sha256_pair(&[0u8; 32], &[0u8; 32]));
        let mut padded = hashes.clone();
        padded.resize(8, pad);
        for chunk_len in [1usize, 2, 4, 8] {
            for start in (0..hashes.len()).step_by(chunk_len) {
                let proof = build_bep52_merkle_proof(&hashes, start, chunk_len, piece_len)
                    .unwrap_or_else(|e| panic!("build proof ({start}, {chunk_len}): {e}"));
                let chunk = &padded[start..start + chunk_len];
                verify_bep52_hash_chunk_proof(root, 5, start, chunk_len, chunk, &proof, piece_len)
                    .unwrap_or_else(|e| panic!("verify proof ({start}, {chunk_len}): {e}"));
                if start + chunk_len > hashes.len() {
                    // An all-zero pad, as the old code sent, must fail.
                    let mut tampered = chunk.to_vec();
                    if let Some(last) = tampered.last_mut() {
                        *last = [0u8; 32];
                    }
                    assert!(
                        verify_bep52_hash_chunk_proof(
                            root, 5, start, chunk_len, &tampered, &proof, piece_len,
                        )
                        .is_err(),
                        "zero pad accepted at ({start}, {chunk_len})"
                    );
                }
            }
        }
        verify_bep52_piece_layer(root, &hashes, 5, piece_len)
            .unwrap_or_else(|e| panic!("verify_bep52_piece_layer: {e}"));
    }

    #[test]
    fn is_unsafe_path_char_matches_canonical_invisible_scalars() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{180E}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            assert!(
                is_unsafe_path_char(ch),
                "expected unsafe path char for U+{:04X}",
                ch as u32
            );
        }
    }
}
