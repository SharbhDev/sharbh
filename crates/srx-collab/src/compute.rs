//! Persistent `sharbh/mesh/1` binary framing, relay byte caps, heartbeat lease tracking,
//! and `iroh::protocol::ProtocolHandler` multiplexing (`design/mesh.md`, `compute-mesh`).

use crate::CollabError;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use serde::{Deserialize, Serialize};
use srx_proto::{
    ActivationQuantHeader, CapacityProbeReq, CapacityProbeResp, DEFAULT_RELAY_DAILY_CAP_MIB,
    DEFAULT_RELAY_TRANSFER_CAP_MIB, DonorProfile, HoldReason, MAX_MESH_CONTROL_FRAME_BYTES,
    MAX_SPEC_DRAFT_FRAME_BYTES, MESH_FRAME_MAGIC, MESH_FRAME_VERSION, MeshFrameKind,
    PipelineStagePlan, PressureLevel, SpecDraftBatchReq, SpecVerifyBatchResp,
    TokenFrontierSnapshot, TryReserveReq, TryReserveResp,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Binary header size for `sharbh/mesh/1` frames:
/// `[magic: 4B "SRXM"][ver: u8 = 1][kind: u8][flags: u16 BE][len: u32 BE]`.
pub const MESH_HEADER_LEN: usize = 12;

/// Maximum prompt payload size on `sharbh/mesh/1` (`4 MiB`).
pub const MAX_MESH_PROMPT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum control or archive chunk payload size on `sharbh/mesh/1` (`16 MiB`).
pub const MAX_MESH_CONTROL_BYTES: usize = MAX_MESH_CONTROL_FRAME_BYTES;

/// Heartbeat send interval in milliseconds (`5 s`).
pub const MESH_HEARTBEAT_INTERVAL_MS: u64 = 5_000;

/// Heartbeat expiration TTL in milliseconds (`15 s`).
pub const MESH_HEARTBEAT_TTL_MS: u64 = 15_000;

/// Modeled `SelfHostedIrohRelay` egress cost in USD per GiB for user warnings.
pub const RELAY_EGRESS_COST_USD_PER_GB: f64 = 0.09;

/// Incremental read chunk cap so untrusted frame headers cannot trigger immediate OOM allocation.
const FRAME_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum serialized `PipelineStagePlan` JSON accepted in `StageInit`.
const MAX_TENSOR_STAGE_INIT_BYTES: usize = MAX_SPEC_DRAFT_FRAME_BYTES;

/// `SRXM` `SpecDraftVerify` flag requesting stochastic Leviathan bps rejection sampling.
pub const SPEC_FLAG_VERIFY_BATCH: u16 = 0;

/// `SRXM` `SpecDraftVerify` reply flag indicating success.
pub const SPEC_FLAG_OK: u16 = 1;

/// `SRXM` `SpecDraftVerify` flag carrying a [`TokenFrontierSnapshot`] init or failover replay.
pub const SPEC_FLAG_FRONTIER_SYNC: u16 = 2;

/// `SRXM` `SpecDraftVerify` flag requesting greedy exact-match speculative verification.
pub const SPEC_FLAG_VERIFY_GREEDY: u16 = 3;

/// Maximum draft tokens permitted inside one `SpecDraftBatchReq`.
pub const MAX_SPEC_DRAFT_TOKENS: usize = 64;

/// Maximum combined prompt + emitted tokens permitted inside one `TokenFrontierSnapshot`.
pub const MAX_SPEC_FRONTIER_TOKENS: usize = 16_384;

const MAX_SPEC_BPS: u16 = 10_000;

/// Maximum size of persisted `<data_dir>/mesh-relay-usage.json`.
const MAX_RELAY_USAGE_FILE_BYTES: u64 = 64 * 1024;

/// Single framed message on the `sharbh/mesh/1` ALPN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshFrame {
    pub kind: MeshFrameKind,
    pub flags: u16,
    pub payload: Vec<u8>,
}

/// Returns the maximum permitted payload size in bytes for `kind`.
pub const fn max_payload_for_kind(kind: MeshFrameKind) -> usize {
    match kind {
        MeshFrameKind::InferStream => MAX_MESH_PROMPT_BYTES,
        MeshFrameKind::SpecDraftVerify => MAX_SPEC_DRAFT_FRAME_BYTES,
        MeshFrameKind::CapacityProbe
        | MeshFrameKind::TryReserve
        | MeshFrameKind::JobSubmit
        | MeshFrameKind::TrailerOrAbort
        | MeshFrameKind::Cancel
        | MeshFrameKind::Heartbeat => MAX_MESH_CONTROL_BYTES,
    }
}

/// Parses a `sharbh/mesh/1` frame `kind` discriminant byte.
pub const fn frame_kind_from_byte(byte: u8) -> Option<MeshFrameKind> {
    match byte {
        0x00 => Some(MeshFrameKind::CapacityProbe),
        0x01 => Some(MeshFrameKind::TryReserve),
        0x02 => Some(MeshFrameKind::JobSubmit),
        0x03 => Some(MeshFrameKind::InferStream),
        0x04 => Some(MeshFrameKind::TrailerOrAbort),
        0x05 => Some(MeshFrameKind::Cancel),
        0x06 => Some(MeshFrameKind::Heartbeat),
        0x07 => Some(MeshFrameKind::SpecDraftVerify),
        _ => None,
    }
}

fn validate_payload_len(kind: MeshFrameKind, len: usize) -> Result<(), CollabError> {
    let max_len = max_payload_for_kind(kind);
    if len > max_len {
        return Err(CollabError::Transport(format!(
            "mesh frame {kind:?} payload {len} exceeds cap {max_len}"
        )));
    }
    Ok(())
}

fn decode_header(
    header: &[u8; MESH_HEADER_LEN],
) -> Result<(MeshFrameKind, u16, usize), CollabError> {
    if header[0..4] != MESH_FRAME_MAGIC {
        return Err(CollabError::Transport(
            "invalid mesh frame magic".to_owned(),
        ));
    }
    if header[4] != MESH_FRAME_VERSION {
        return Err(CollabError::Transport(format!(
            "unsupported mesh frame version {}",
            header[4]
        )));
    }
    let kind = frame_kind_from_byte(header[5]).ok_or_else(|| {
        CollabError::Transport(format!("unknown mesh frame kind {:#04x}", header[5]))
    })?;
    let flags = u16::from_be_bytes([header[6], header[7]]);
    let payload_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    validate_payload_len(kind, payload_len)?;
    Ok((kind, flags, payload_len))
}

/// Encodes one [`MeshFrame`] into its `sharbh/mesh/1` binary wire format.
pub fn encode_mesh_frame(frame: &MeshFrame) -> Result<Vec<u8>, CollabError> {
    validate_payload_len(frame.kind, frame.payload.len())?;
    let len_u32 = u32::try_from(frame.payload.len())
        .map_err(|_| CollabError::Transport("mesh frame payload exceeds u32".to_owned()))?;
    let total = MESH_HEADER_LEN
        .checked_add(frame.payload.len())
        .ok_or_else(|| CollabError::Transport("mesh frame size overflow".to_owned()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&MESH_FRAME_MAGIC);
    out.push(MESH_FRAME_VERSION);
    out.push(frame.kind as u8);
    out.extend_from_slice(&frame.flags.to_be_bytes());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

/// Decodes one complete `sharbh/mesh/1` frame from `bytes`.
pub fn decode_mesh_frame(bytes: &[u8]) -> Result<MeshFrame, CollabError> {
    if bytes.len() < MESH_HEADER_LEN {
        return Err(CollabError::Transport(
            "truncated mesh frame header".to_owned(),
        ));
    }
    let header: [u8; MESH_HEADER_LEN] = bytes[..MESH_HEADER_LEN]
        .try_into()
        .map_err(|_| CollabError::Transport("truncated mesh frame header".to_owned()))?;
    let (kind, flags, payload_len) = decode_header(&header)?;
    let expected = MESH_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| CollabError::Transport("mesh frame length overflow".to_owned()))?;
    if bytes.len() != expected {
        return Err(CollabError::Transport(format!(
            "mesh frame length mismatch: expected {expected}, got {}",
            bytes.len()
        )));
    }
    Ok(MeshFrame {
        kind,
        flags,
        payload: bytes[MESH_HEADER_LEN..].to_vec(),
    })
}

/// Writes one framed `sharbh/mesh/1` message onto an `iroh` QUIC [`SendStream`].
pub async fn write_mesh_frame(send: &mut SendStream, frame: &MeshFrame) -> Result<(), CollabError> {
    let wire = encode_mesh_frame(frame)?;
    send.write_all(&wire)
        .await
        .map_err(|e| CollabError::Transport(format!("write mesh frame: {e}")))
}

async fn read_exact_chunked(
    recv: &mut RecvStream,
    payload_len: usize,
    label: &str,
) -> Result<Vec<u8>, CollabError> {
    if payload_len == 0 {
        return Ok(Vec::new());
    }
    let first_cap = payload_len.min(FRAME_READ_CHUNK_BYTES);
    let mut payload = Vec::with_capacity(first_cap);
    let mut chunk = vec![0u8; first_cap];
    while payload.len() < payload_len {
        let need = (payload_len - payload.len()).min(chunk.len());
        recv.read_exact(&mut chunk[..need])
            .await
            .map_err(|e| CollabError::Transport(format!("read {label} payload: {e}")))?;
        payload.extend_from_slice(&chunk[..need]);
    }
    Ok(payload)
}

/// Reads one framed `sharbh/mesh/1` message from an `iroh` QUIC [`RecvStream`].
///
/// Validates header magic, version, kind, and payload cap and reads incrementally in bounded chunks.
pub async fn read_mesh_frame(recv: &mut RecvStream) -> Result<MeshFrame, CollabError> {
    let mut header = [0u8; MESH_HEADER_LEN];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| CollabError::Transport(format!("read mesh header: {e}")))?;
    let (kind, flags, payload_len) = decode_header(&header)?;
    let payload = read_exact_chunked(recv, payload_len, "mesh").await?;
    Ok(MeshFrame {
        kind,
        flags,
        payload,
    })
}

/// Persisted UTC-day relay byte usage record (`<data_dir>/mesh-relay-usage.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayUsageRecord {
    pub utc_day: String,
    pub bytes: u64,
}

fn validate_clean_usage_path(path: &Path) -> Result<(), CollabError> {
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(CollabError::Io("invalid relay usage path".to_owned()));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(CollabError::Io(
            "relay usage path is a symlink or non-regular file".to_owned(),
        ));
    }
    Ok(())
}

fn validate_utc_day(utc_day: &str) -> Result<(), CollabError> {
    let bytes = utc_day.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        return Err(CollabError::Io(format!(
            "invalid UTC day '{utc_day}': expected YYYY-MM-DD"
        )));
    }
    Ok(())
}

/// Formats `SystemTime::now()` as a UTC calendar date `YYYY-MM-DD` without external crates.
pub fn current_utc_day() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    // Howard Hinnant's civil-from-days algorithm (Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Returns the current wall clock timestamp in milliseconds since Unix epoch.
pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Persistent UTC-day byte ledger enforcing `SelfHostedIrohRelay` transfer and daily caps.
#[derive(Debug, Clone)]
pub struct RelayUsageLedger {
    path: PathBuf,
    per_transfer_cap_bytes: u64,
    daily_cap_bytes: u64,
    io_lock: Arc<std::sync::Mutex<()>>,
}

impl RelayUsageLedger {
    /// Opens a relay usage ledger at `<data_dir>/mesh-relay-usage.json` with default caps
    /// (`16 MiB` per transfer, `256 MiB` per UTC day).
    pub fn new(data_dir: &Path) -> Self {
        Self::with_caps(
            data_dir.join("mesh-relay-usage.json"),
            u64::from(DEFAULT_RELAY_TRANSFER_CAP_MIB) * 1024 * 1024,
            u64::from(DEFAULT_RELAY_DAILY_CAP_MIB) * 1024 * 1024,
        )
    }

    /// Creates a relay usage ledger with explicit file path and byte caps.
    pub fn with_caps(path: PathBuf, per_transfer_cap_bytes: u64, daily_cap_bytes: u64) -> Self {
        Self {
            path,
            per_transfer_cap_bytes,
            daily_cap_bytes,
            io_lock: Arc::new(std::sync::Mutex::new(())),
        }
    }

    /// Returns the persisted ledger file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the current record from disk, or returns a zeroed record for `utc_day`.
    pub fn load(&self, utc_day: &str) -> Result<RelayUsageRecord, CollabError> {
        validate_utc_day(utc_day)?;
        validate_clean_usage_path(&self.path)?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = match opts.open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RelayUsageRecord {
                    utc_day: utc_day.to_owned(),
                    bytes: 0,
                });
            }
            Err(e) => return Err(CollabError::Io(format!("open relay usage ledger: {e}"))),
        };
        let meta = file
            .metadata()
            .map_err(|e| CollabError::Io(format!("stat relay usage ledger: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(CollabError::Io(
                "relay usage ledger must be a regular non-symlink file".to_owned(),
            ));
        }
        if meta.len() > MAX_RELAY_USAGE_FILE_BYTES {
            return Err(CollabError::Io(format!(
                "relay usage ledger exceeds {MAX_RELAY_USAGE_FILE_BYTES} bytes"
            )));
        }
        let mut buf = Vec::new();
        file.take(MAX_RELAY_USAGE_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| CollabError::Io(format!("read relay usage ledger: {e}")))?;
        if (buf.len() as u64) > MAX_RELAY_USAGE_FILE_BYTES {
            return Err(CollabError::Io(format!(
                "relay usage ledger exceeds {MAX_RELAY_USAGE_FILE_BYTES} bytes"
            )));
        }
        let raw = String::from_utf8(buf)
            .map_err(|e| CollabError::Storage(format!("relay usage ledger UTF-8: {e}")))?;
        let record: RelayUsageRecord = serde_json::from_str(&raw)
            .map_err(|e| CollabError::Storage(format!("parse relay usage ledger: {e}")))?;
        validate_utc_day(&record.utc_day)?;
        Ok(record)
    }

    fn save(&self, record: &RelayUsageRecord) -> Result<(), CollabError> {
        validate_clean_usage_path(&self.path)?;
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            if let Ok(pmeta) = fs::symlink_metadata(parent)
                && (pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir())
            {
                return Err(CollabError::Io(
                    "relay usage parent must be a regular non-symlink directory".to_owned(),
                ));
            }
            fs::create_dir_all(parent)
                .map_err(|e| CollabError::Io(format!("create relay usage dir: {e}")))?;
        }
        let encoded = serde_json::to_vec(record)
            .map_err(|e| CollabError::Storage(format!("encode relay usage ledger: {e}")))?;
        let fname = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("mesh-relay-usage.json");
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut created = None;
        for attempt in 0u32..16 {
            let candidate = self
                .path
                .with_file_name(format!(".{fname}.{pid}.{nanos}.{attempt}.tmp"));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            match opts.open(&candidate) {
                Ok(file) => {
                    created = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(CollabError::Io(format!(
                        "create temp relay usage file: {e}"
                    )));
                }
            }
        }
        let Some((tmp_path, mut file)) = created else {
            return Err(CollabError::Io(
                "failed to allocate unique temp relay usage file".to_owned(),
            ));
        };
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(CollabError::Io(format!("stat temp relay usage file: {e}")));
            }
        };
        if !meta.file_type().is_file() {
            let _ = fs::remove_file(&tmp_path);
            return Err(CollabError::Io(
                "temp relay usage file must be a regular file".to_owned(),
            ));
        }
        if let Err(e) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CollabError::Io(format!("write temp relay usage file: {e}")));
        }
        drop(file);
        if let Err(e) = validate_clean_usage_path(&self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CollabError::Io(format!("commit relay usage ledger: {e}")));
        }
        Ok(())
    }

    /// Checks transfer and UTC-day relay byte caps, records `transfer_bytes`, and persists.
    ///
    /// When `allow_relay_bulk` is `true`, the single-transfer and daily caps are bypassed for
    /// this transfer while bytes remain counted toward the UTC-day total.
    pub fn check_and_record(
        &self,
        transfer_bytes: u64,
        utc_day: &str,
        allow_relay_bulk: bool,
    ) -> Result<RelayUsageRecord, CollabError> {
        validate_utc_day(utc_day)?;
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| CollabError::Storage("relay ledger lock poisoned".to_owned()))?;
        let mut record = self.load(utc_day)?;
        if record.utc_day != utc_day {
            record = RelayUsageRecord {
                utc_day: utc_day.to_owned(),
                bytes: 0,
            };
        }
        let est_cost_usd =
            (transfer_bytes as f64 / (1024.0 * 1024.0 * 1024.0)) * RELAY_EGRESS_COST_USD_PER_GB;
        if !allow_relay_bulk {
            if transfer_bytes > self.per_transfer_cap_bytes {
                return Err(CollabError::Transport(format!(
                    "relay transfer {transfer_bytes} B exceeds per-transfer cap {} B (est. egress ${est_cost_usd:.4} at ${RELAY_EGRESS_COST_USD_PER_GB:.2}/GB); pass --allow-relay-bulk to override",
                    self.per_transfer_cap_bytes
                )));
            }
            let next_total = record.bytes.saturating_add(transfer_bytes);
            if next_total > self.daily_cap_bytes {
                return Err(CollabError::Transport(format!(
                    "relay daily total {next_total} B exceeds UTC-day cap {} B (est. egress ${est_cost_usd:.4} at ${RELAY_EGRESS_COST_USD_PER_GB:.2}/GB); pass --allow-relay-bulk to override",
                    self.daily_cap_bytes
                )));
            }
        }
        record.bytes = record.bytes.saturating_add(transfer_bytes);
        self.save(&record)?;
        Ok(record)
    }
}

/// Maximum active lease entries retained by [`MeshLeaseTracker`].
pub const MAX_ACTIVE_MESH_LEASES: usize = 4_096;

/// Maximum paired peer keys accepted in allowlists.
pub const MAX_ALLOWED_MESH_PEERS: usize = 256;

/// Maximum requested mesh lease TTL in milliseconds (`1 h`).
pub const MAX_MESH_LEASE_TTL_MS: u32 = 3_600_000;

type LeaseEntry = (u64, Option<[u8; 32]>);

/// Thread-safe active lease and heartbeat tracker for `srx-mesh`.
#[derive(Debug, Default)]
pub struct MeshLeaseTracker {
    leases: Mutex<BTreeMap<[u8; 16], LeaseEntry>>,
}

impl MeshLeaseTracker {
    /// Creates an empty lease tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `lease_id` with an initial heartbeat timestamp `now_ms`.
    pub fn register(&self, lease_id: [u8; 16], now_ms: u64) {
        if lease_id == [0u8; 16] {
            return;
        }
        if let Ok(mut guard) = self.leases.lock() {
            if guard.len() >= MAX_ACTIVE_MESH_LEASES && !guard.contains_key(&lease_id) {
                return;
            }
            guard.insert(lease_id, (now_ms, None));
        }
    }

    /// Registers or refreshes `lease_id` bound to authenticated `peer`.
    ///
    /// Rejects zero IDs, cross-peer collisions, and inserts past [`MAX_ACTIVE_MESH_LEASES`].
    pub fn try_register_for_peer(&self, peer: [u8; 32], lease_id: [u8; 16], now_ms: u64) -> bool {
        if lease_id == [0u8; 16] {
            return false;
        }
        let Ok(mut guard) = self.leases.lock() else {
            return false;
        };
        if let Some((last, owner)) = guard.get_mut(&lease_id) {
            if *owner != Some(peer) {
                return false;
            }
            *last = now_ms;
            return true;
        }
        if guard.len() >= MAX_ACTIVE_MESH_LEASES {
            return false;
        }
        guard.insert(lease_id, (now_ms, Some(peer)));
        true
    }

    /// Returns whether `lease_id` is active and owned by `peer`.
    pub fn is_owned_by(&self, peer: [u8; 32], lease_id: [u8; 16]) -> bool {
        if lease_id == [0u8; 16] {
            return false;
        }
        self.leases
            .lock()
            .map(|g| {
                g.get(&lease_id)
                    .is_some_and(|(_, owner)| *owner == Some(peer))
            })
            .unwrap_or(false)
    }

    /// Refreshes the heartbeat timestamp for an active `lease_id`.
    pub fn heartbeat(&self, lease_id: [u8; 16], now_ms: u64) -> bool {
        if let Ok(mut guard) = self.leases.lock()
            && let Some((last, _)) = guard.get_mut(&lease_id)
        {
            *last = now_ms;
            return true;
        }
        false
    }

    /// Refreshes the heartbeat timestamp for `lease_id` only if owned by `peer`.
    pub fn heartbeat_for_peer(&self, peer: [u8; 32], lease_id: [u8; 16], now_ms: u64) -> bool {
        if lease_id == [0u8; 16] {
            return false;
        }
        if let Ok(mut guard) = self.leases.lock()
            && let Some((last, owner)) = guard.get_mut(&lease_id)
            && *owner == Some(peer)
        {
            *last = now_ms;
            return true;
        }
        false
    }

    /// Cancels and removes `lease_id` immediately.
    pub fn cancel(&self, lease_id: [u8; 16]) -> bool {
        if let Ok(mut guard) = self.leases.lock() {
            return guard.remove(&lease_id).is_some();
        }
        false
    }

    /// Cancels and removes `lease_id` only if owned by `peer`.
    pub fn cancel_for_peer(&self, peer: [u8; 32], lease_id: [u8; 16]) -> bool {
        if lease_id == [0u8; 16] {
            return false;
        }
        let Ok(mut guard) = self.leases.lock() else {
            return false;
        };
        if guard
            .get(&lease_id)
            .is_some_and(|(_, owner)| *owner == Some(peer))
        {
            return guard.remove(&lease_id).is_some();
        }
        false
    }

    /// Removes and returns all leases whose heartbeat age is at least `ttl_ms`.
    pub fn reap_expired(&self, now_ms: u64, ttl_ms: u64) -> Vec<[u8; 16]> {
        let Ok(mut guard) = self.leases.lock() else {
            return Vec::new();
        };
        let expired: Vec<[u8; 16]> = guard
            .iter()
            .filter_map(|(id, (last, _))| (now_ms.saturating_sub(*last) >= ttl_ms).then_some(*id))
            .collect();
        for id in &expired {
            guard.remove(id);
        }
        expired
    }

    /// Returns whether `lease_id` is currently active.
    pub fn is_active(&self, lease_id: [u8; 16]) -> bool {
        self.leases
            .lock()
            .map(|g| g.contains_key(&lease_id))
            .unwrap_or(false)
    }

    /// Returns the number of currently active leases.
    pub fn active_count(&self) -> usize {
        self.leases.lock().map(|g| g.len()).unwrap_or(0)
    }
}

/// Reaps leases whose heartbeat age is at least `ttl_ms` and forwards `CMD_MESH_CANCEL_LEASE`
/// notifications to `srxd` over `worker_sock` when configured.
#[cfg(unix)]
pub fn reap_expired_and_notify_worker(
    leases: &MeshLeaseTracker,
    worker_sock: Option<&Path>,
    now_ms: u64,
    ttl_ms: u64,
) -> usize {
    let expired = leases.reap_expired(now_ms, ttl_ms);
    if expired.is_empty() {
        return 0;
    }
    if let Some(sock) = worker_sock
        && validate_worker_sock_path(sock).is_ok()
    {
        for lease_id in &expired {
            if let Ok(payload) = serde_json::to_vec(&serde_json::json!({ "lease_id": lease_id }))
                && let Ok(mut client) =
                    srx_proto::LocalRpcClient::connect(sock, srx_proto::SocketPlane::Worker)
            {
                let _ = client.call_raw(srx_proto::rpc_kind::CMD_MESH_CANCEL_LEASE, payload);
            }
        }
    }
    expired.len()
}

/// Dispatches decoded `sharbh/mesh/1` request frames to a response frame.
pub trait MeshFrameHandler: Send + Sync + fmt::Debug + 'static {
    fn handle_frame(
        &self,
        remote_peer: [u8; 32],
        frame: MeshFrame,
        leases: &MeshLeaseTracker,
    ) -> MeshFrame;
}

/// Parses a 64-character ASCII hex Ed25519 public key into `[u8; 32]`.
///
/// Rejects all-zero and weak small-order Ed25519 points.
pub fn parse_ed25519_hex(raw: &str) -> Result<[u8; 32], CollabError> {
    if raw.len() != 64 || !raw.is_ascii() {
        return Err(CollabError::Transport(
            "peer Ed25519 key must be 64 ASCII hex characters".to_owned(),
        ));
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    if out.iter().all(|&b| b == 0) {
        return Err(CollabError::Transport(
            "peer Ed25519 key must not be all zeros".to_owned(),
        ));
    }
    if let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&out)
        && vk.is_weak()
    {
        return Err(CollabError::Transport(
            "peer Ed25519 key must not be a weak small-order point".to_owned(),
        ));
    }
    Ok(out)
}

fn validate_try_reserve_req(req: &TryReserveReq) -> Result<(), HoldReason> {
    if req.lease_id == [0u8; 16]
        || req.peer_device_id == [0u8; 16]
        || req.origin == srx_proto::LeaseOrigin::Local
        || req.ttl_ms == 0
        || req.ttl_ms > MAX_MESH_LEASE_TTL_MS
    {
        return Err(HoldReason::PolicyDenied);
    }
    Ok(())
}

#[cfg(unix)]
fn is_invisible_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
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
        )
}

#[cfg(unix)]
fn validate_worker_sock_path(path: &Path) -> Result<(), CollabError> {
    let text = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || text.chars().any(is_invisible_or_control)
    {
        return Err(CollabError::Transport(
            "invalid worker socket path".to_owned(),
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(CollabError::Transport(
            "worker socket path must not be a symlink".to_owned(),
        ));
    }
    Ok(())
}

fn decode_hex_nibble(b: u8) -> Result<u8, CollabError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CollabError::Transport(
            "invalid hex character in peer Ed25519 key".to_owned(),
        )),
    }
}

/// Bridges authenticated `sharbh/mesh/1` frames to `srxd`'s `SocketPlane::Worker` UDS socket
/// and enforces UTC-day [`RelayUsageLedger`] caps when running over `InternetRelay`.
#[derive(Debug)]
pub struct DaemonBridgeMeshFrameHandler {
    worker_sock: PathBuf,
    spec_sock: Option<PathBuf>,
    relay_ledger: Option<RelayUsageLedger>,
    allow_relay_bulk: bool,
}

impl DaemonBridgeMeshFrameHandler {
    /// Creates a bridge handler targeting `worker_sock` with optional relay byte caps.
    pub fn new(
        worker_sock: PathBuf,
        relay_ledger: Option<RelayUsageLedger>,
        allow_relay_bulk: bool,
    ) -> Self {
        Self {
            worker_sock,
            spec_sock: None,
            relay_ledger,
            allow_relay_bulk,
        }
    }

    /// Configures an optional local `SRXM` speculative verifier UDS target.
    pub fn with_spec_sock(mut self, spec_sock: Option<PathBuf>) -> Self {
        self.spec_sock = spec_sock;
        self
    }

    #[cfg(unix)]
    fn forward_worker_rpc(&self, kind: u16, payload: Vec<u8>) -> Result<Vec<u8>, CollabError> {
        validate_worker_sock_path(&self.worker_sock)?;
        let mut client =
            srx_proto::LocalRpcClient::connect(&self.worker_sock, srx_proto::SocketPlane::Worker)
                .map_err(|e| CollabError::Transport(format!("connect worker socket: {e}")))?;
        client
            .call_raw(kind, payload)
            .map_err(|e| CollabError::Transport(format!("worker rpc {kind:#06x}: {e}")))
    }
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkerJobSubmitWire {
    job_id: String,
    lease_id: [u8; 16],
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkerInferStreamWire {
    request_id: String,
    lease_id: [u8; 16],
}

#[cfg(unix)]
fn is_valid_dispatch_id(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 128 && !raw.chars().any(char::is_control)
}

#[cfg(unix)]
fn deny_capacity_probe(probe_id: [u8; 16]) -> MeshFrame {
    let resp = CapacityProbeResp {
        probe_id,
        free_ram_mib: 0,
        free_vram_mib: 0,
        gpu_backend: "none".to_owned(),
        donor_profile: DonorProfile::Off,
        pressure_level: PressureLevel::Nominal,
        cooldown_remaining_ms: 0,
        prefix_warm: false,
    };
    MeshFrame {
        kind: MeshFrameKind::CapacityProbe,
        flags: 0,
        payload: serde_json::to_vec(&resp).unwrap_or_default(),
    }
}

#[cfg(unix)]
fn abort_hold(reason: &str) -> MeshFrame {
    let payload = serde_json::json!({ "hold": reason });
    MeshFrame {
        kind: MeshFrameKind::TrailerOrAbort,
        flags: 1,
        payload: serde_json::to_vec(&payload).unwrap_or_default(),
    }
}

impl MeshFrameHandler for DaemonBridgeMeshFrameHandler {
    fn handle_frame(
        &self,
        remote_peer: [u8; 32],
        frame: MeshFrame,
        leases: &MeshLeaseTracker,
    ) -> MeshFrame {
        if let Some(ref ledger) = self.relay_ledger
            && ledger
                .check_and_record(
                    frame.payload.len() as u64,
                    &current_utc_day(),
                    self.allow_relay_bulk,
                )
                .is_err()
        {
            return MeshFrame {
                kind: MeshFrameKind::TrailerOrAbort,
                flags: 1,
                payload: br#"{"hold":"RelayCapExceeded"}"#.to_vec(),
            };
        }

        #[cfg(unix)]
        {
            let now_ms = current_unix_ms();
            match frame.kind {
                MeshFrameKind::TryReserve => {
                    let req = match serde_json::from_slice::<TryReserveReq>(&frame.payload) {
                        Ok(r) => r,
                        Err(_) => {
                            return deny_try_reserve([0u8; 16], HoldReason::PolicyDenied);
                        }
                    };
                    if let Err(reason) = validate_try_reserve_req(&req) {
                        return deny_try_reserve(req.lease_id, reason);
                    }
                    if leases.is_active(req.lease_id)
                        && !leases.is_owned_by(remote_peer, req.lease_id)
                    {
                        return deny_try_reserve(req.lease_id, HoldReason::PolicyDenied);
                    }
                    let Ok(encoded) = serde_json::to_vec(&req) else {
                        return deny_try_reserve(req.lease_id, HoldReason::PolicyDenied);
                    };
                    match self
                        .forward_worker_rpc(srx_proto::rpc_kind::CMD_MESH_TRY_RESERVE, encoded)
                    {
                        Ok(resp_bytes) => {
                            if resp_bytes.len() > MAX_MESH_CONTROL_BYTES {
                                return deny_try_reserve(
                                    req.lease_id,
                                    HoldReason::PlatformUnavailable,
                                );
                            }
                            let Ok(mut resp) =
                                serde_json::from_slice::<TryReserveResp>(&resp_bytes)
                            else {
                                return deny_try_reserve(
                                    req.lease_id,
                                    HoldReason::PlatformUnavailable,
                                );
                            };
                            if resp.granted {
                                if resp.lease_id != req.lease_id {
                                    return deny_try_reserve(
                                        req.lease_id,
                                        HoldReason::PolicyDenied,
                                    );
                                }
                                if !leases.try_register_for_peer(remote_peer, resp.lease_id, now_ms)
                                {
                                    resp.granted = false;
                                    resp.hold_reason = Some(HoldReason::PoolSaturated);
                                }
                            }
                            let payload = serde_json::to_vec(&resp).unwrap_or_default();
                            if let Some(ref ledger) = self.relay_ledger
                                && ledger
                                    .check_and_record(
                                        payload.len() as u64,
                                        &current_utc_day(),
                                        self.allow_relay_bulk,
                                    )
                                    .is_err()
                            {
                                if resp.granted {
                                    let _ = leases.cancel_for_peer(remote_peer, resp.lease_id);
                                }
                                return MeshFrame {
                                    kind: MeshFrameKind::TrailerOrAbort,
                                    flags: 1,
                                    payload: br#"{"hold":"RelayCapExceeded"}"#.to_vec(),
                                };
                            }
                            MeshFrame {
                                kind: MeshFrameKind::TryReserve,
                                flags: 1,
                                payload,
                            }
                        }
                        Err(_) => deny_try_reserve(req.lease_id, HoldReason::PlatformUnavailable),
                    }
                }
                MeshFrameKind::Heartbeat => {
                    let ok = if frame.payload.len() == 16 {
                        let mut id = [0u8; 16];
                        id.copy_from_slice(&frame.payload);
                        if id == [0u8; 16] || !leases.is_owned_by(remote_peer, id) {
                            false
                        } else if let Ok(encoded) =
                            serde_json::to_vec(&serde_json::json!({ "lease_id": id }))
                            && let Ok(resp_bytes) = self.forward_worker_rpc(
                                srx_proto::rpc_kind::CMD_MESH_HEARTBEAT,
                                encoded,
                            )
                            && let Ok(val) =
                                serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                            && val.get("acked").and_then(serde_json::Value::as_bool) == Some(true)
                        {
                            leases.heartbeat_for_peer(remote_peer, id, now_ms)
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    MeshFrame {
                        kind: MeshFrameKind::Heartbeat,
                        flags: u16::from(ok),
                        payload: Vec::new(),
                    }
                }
                MeshFrameKind::Cancel => {
                    let ok = if frame.payload.len() == 16 {
                        let mut id = [0u8; 16];
                        id.copy_from_slice(&frame.payload);
                        if id == [0u8; 16] || !leases.is_owned_by(remote_peer, id) {
                            false
                        } else if let Ok(encoded) =
                            serde_json::to_vec(&serde_json::json!({ "lease_id": id }))
                            && let Ok(resp_bytes) = self.forward_worker_rpc(
                                srx_proto::rpc_kind::CMD_MESH_CANCEL_LEASE,
                                encoded,
                            )
                            && let Ok(val) =
                                serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                            && val.get("cancelled").and_then(serde_json::Value::as_bool)
                                == Some(true)
                        {
                            leases.cancel_for_peer(remote_peer, id)
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    MeshFrame {
                        kind: MeshFrameKind::Cancel,
                        flags: u16::from(ok),
                        payload: Vec::new(),
                    }
                }
                MeshFrameKind::CapacityProbe => {
                    if frame.payload.len() > 4096 {
                        return deny_capacity_probe([0u8; 16]);
                    }
                    let Ok(req) = serde_json::from_slice::<CapacityProbeReq>(&frame.payload) else {
                        return deny_capacity_probe([0u8; 16]);
                    };
                    let Ok(encoded) = serde_json::to_vec(&req) else {
                        return deny_capacity_probe(req.probe_id);
                    };
                    match self
                        .forward_worker_rpc(srx_proto::rpc_kind::CMD_MESH_PROBE_PEERS, encoded)
                    {
                        Ok(resp_bytes) if resp_bytes.len() <= MAX_MESH_CONTROL_BYTES => {
                            let Ok(resp) = serde_json::from_slice::<CapacityProbeResp>(&resp_bytes)
                            else {
                                return deny_capacity_probe(req.probe_id);
                            };
                            if resp.probe_id != req.probe_id {
                                return deny_capacity_probe(req.probe_id);
                            }
                            let payload = serde_json::to_vec(&resp).unwrap_or_default();
                            if let Some(ref ledger) = self.relay_ledger
                                && ledger
                                    .check_and_record(
                                        payload.len() as u64,
                                        &current_utc_day(),
                                        self.allow_relay_bulk,
                                    )
                                    .is_err()
                            {
                                return abort_hold("RelayCapExceeded");
                            }
                            MeshFrame {
                                kind: MeshFrameKind::CapacityProbe,
                                flags: 1,
                                payload,
                            }
                        }
                        _ => deny_capacity_probe(req.probe_id),
                    }
                }
                MeshFrameKind::JobSubmit => {
                    let Ok(req) = serde_json::from_slice::<WorkerJobSubmitWire>(&frame.payload)
                    else {
                        return abort_hold("PolicyDenied");
                    };
                    if !is_valid_dispatch_id(&req.job_id)
                        || req.lease_id == [0u8; 16]
                        || !leases.is_owned_by(remote_peer, req.lease_id)
                    {
                        return abort_hold("PolicyDenied");
                    }
                    let Ok(encoded) = serde_json::to_vec(&req) else {
                        return abort_hold("PolicyDenied");
                    };
                    match self.forward_worker_rpc(srx_proto::rpc_kind::CMD_MESH_SUBMIT_JOB, encoded)
                    {
                        Ok(resp_bytes) if resp_bytes.len() <= MAX_MESH_CONTROL_BYTES => {
                            let Ok(val) = serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                            else {
                                return abort_hold("PolicyDenied");
                            };
                            if val.get("accepted").and_then(serde_json::Value::as_bool)
                                != Some(true)
                            {
                                return abort_hold("PolicyDenied");
                            }
                            if let Some(ref ledger) = self.relay_ledger
                                && ledger
                                    .check_and_record(
                                        resp_bytes.len() as u64,
                                        &current_utc_day(),
                                        self.allow_relay_bulk,
                                    )
                                    .is_err()
                            {
                                return abort_hold("RelayCapExceeded");
                            }
                            MeshFrame {
                                kind: MeshFrameKind::JobSubmit,
                                flags: 1,
                                payload: resp_bytes,
                            }
                        }
                        _ => abort_hold("PolicyDenied"),
                    }
                }
                MeshFrameKind::InferStream => {
                    let Ok(req) = serde_json::from_slice::<WorkerInferStreamWire>(&frame.payload)
                    else {
                        return abort_hold("PolicyDenied");
                    };
                    if !is_valid_dispatch_id(&req.request_id)
                        || req.lease_id == [0u8; 16]
                        || !leases.is_owned_by(remote_peer, req.lease_id)
                    {
                        return abort_hold("PolicyDenied");
                    }
                    let Ok(encoded) = serde_json::to_vec(&req) else {
                        return abort_hold("PolicyDenied");
                    };
                    match self
                        .forward_worker_rpc(srx_proto::rpc_kind::CMD_MESH_STREAM_INFER, encoded)
                    {
                        Ok(resp_bytes) if resp_bytes.len() <= MAX_MESH_CONTROL_BYTES => {
                            let Ok(val) = serde_json::from_slice::<serde_json::Value>(&resp_bytes)
                            else {
                                return abort_hold("PolicyDenied");
                            };
                            if val.get("accepted").and_then(serde_json::Value::as_bool)
                                != Some(true)
                            {
                                return abort_hold("PolicyDenied");
                            }
                            if let Some(ref ledger) = self.relay_ledger
                                && ledger
                                    .check_and_record(
                                        resp_bytes.len() as u64,
                                        &current_utc_day(),
                                        self.allow_relay_bulk,
                                    )
                                    .is_err()
                            {
                                return abort_hold("RelayCapExceeded");
                            }
                            MeshFrame {
                                kind: MeshFrameKind::InferStream,
                                flags: 1,
                                payload: resp_bytes,
                            }
                        }
                        _ => abort_hold("PolicyDenied"),
                    }
                }
                MeshFrameKind::SpecDraftVerify => {
                    if let Err(reason) =
                        validate_spec_draft_verify_request(frame.flags, &frame.payload)
                    {
                        return deny_spec_draft_verify(reason);
                    }
                    let Some(ref sock) = self.spec_sock else {
                        return DefaultMeshFrameHandler.handle_frame(remote_peer, frame, leases);
                    };
                    match forward_spec_uds(sock, &frame) {
                        Ok(resp) => {
                            if let Some(ref ledger) = self.relay_ledger
                                && ledger
                                    .check_and_record(
                                        resp.payload.len() as u64,
                                        &current_utc_day(),
                                        self.allow_relay_bulk,
                                    )
                                    .is_err()
                            {
                                return abort_hold("RelayCapExceeded");
                            }
                            resp
                        }
                        Err(_) => deny_spec_draft_verify(HoldReason::PlatformUnavailable),
                    }
                }
                MeshFrameKind::TrailerOrAbort => {
                    DefaultMeshFrameHandler.handle_frame(remote_peer, frame, leases)
                }
            }
        }
        #[cfg(not(unix))]
        {
            DefaultMeshFrameHandler.handle_frame(remote_peer, frame, leases)
        }
    }
}

fn deny_try_reserve(lease_id: [u8; 16], reason: HoldReason) -> MeshFrame {
    let resp = TryReserveResp {
        lease_id,
        granted: false,
        hold_reason: Some(reason),
        cooldown_remaining_ms: 0,
    };
    MeshFrame {
        kind: MeshFrameKind::TryReserve,
        flags: 1,
        payload: serde_json::to_vec(&resp).unwrap_or_default(),
    }
}

/// Validates an incoming `SpecDraftVerify` (`0x07`) request payload before touching local UDS.
pub fn validate_spec_draft_verify_request(flags: u16, payload: &[u8]) -> Result<(), HoldReason> {
    if payload.len() > MAX_SPEC_DRAFT_FRAME_BYTES {
        return Err(HoldReason::PolicyDenied);
    }
    match flags {
        SPEC_FLAG_VERIFY_BATCH | SPEC_FLAG_VERIFY_GREEDY => {
            let req = serde_json::from_slice::<SpecDraftBatchReq>(payload)
                .map_err(|_| HoldReason::PolicyDenied)?;
            if req.draft_tokens.is_empty()
                || req.draft_tokens.len() > MAX_SPEC_DRAFT_TOKENS
                || req.draft_tokens.len() != req.draft_probs_bps.len()
                || req.draft_probs_bps.iter().any(|&bps| bps > MAX_SPEC_BPS)
            {
                return Err(HoldReason::PolicyDenied);
            }
            Ok(())
        }
        SPEC_FLAG_FRONTIER_SYNC => {
            let snap = serde_json::from_slice::<TokenFrontierSnapshot>(payload)
                .map_err(|_| HoldReason::PolicyDenied)?;
            if snap.prompt_tokens.is_empty()
                || snap.prompt_tokens.len() > MAX_SPEC_FRONTIER_TOKENS
                || snap.emitted_tokens.len() > MAX_SPEC_FRONTIER_TOKENS
                || snap
                    .prompt_tokens
                    .len()
                    .saturating_add(snap.emitted_tokens.len())
                    > MAX_SPEC_FRONTIER_TOKENS
            {
                return Err(HoldReason::PolicyDenied);
            }
            Ok(())
        }
        _ => Err(HoldReason::PolicyDenied),
    }
}

/// Validates a `SpecDraftVerify` (`0x07`) reply frame's kind, flags, size, and JSON payload.
pub fn validate_spec_verify_reply_frame(
    frame: &MeshFrame,
) -> Result<SpecVerifyBatchResp, CollabError> {
    if frame.kind != MeshFrameKind::SpecDraftVerify
        || frame.payload.len() > MAX_SPEC_DRAFT_FRAME_BYTES
        || !matches!(frame.flags, 0 | SPEC_FLAG_OK)
    {
        return Err(CollabError::Transport(
            "unexpected SpecDraftVerify reply frame".to_owned(),
        ));
    }
    serde_json::from_slice::<SpecVerifyBatchResp>(&frame.payload)
        .map_err(|e| CollabError::Transport(format!("decode SpecVerifyBatchResp: {e}")))
}

fn deny_spec_draft_verify(reason: HoldReason) -> MeshFrame {
    let resp = SpecVerifyBatchResp {
        session_id: [0u8; 16],
        round_seq: 0,
        accepted_count: 0,
        bonus_token: None,
        hold_reason: Some(reason),
    };
    MeshFrame {
        kind: MeshFrameKind::SpecDraftVerify,
        flags: 0,
        payload: serde_json::to_vec(&resp).unwrap_or_default(),
    }
}

#[cfg(unix)]
fn forward_spec_uds(spec_sock: &Path, frame: &MeshFrame) -> Result<MeshFrame, CollabError> {
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    validate_worker_sock_path(spec_sock)?;
    let wire = encode_mesh_frame(frame)?;
    let mut stream = UnixStream::connect(spec_sock)
        .map_err(|e| CollabError::Transport(format!("connect spec socket: {e}")))?;
    let timeout = Duration::from_secs(30);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(&wire)
        .map_err(|e| CollabError::Transport(format!("write spec uds frame: {e}")))?;
    stream
        .flush()
        .map_err(|e| CollabError::Transport(format!("flush spec uds frame: {e}")))?;

    let mut header = [0u8; MESH_HEADER_LEN];
    stream
        .read_exact(&mut header)
        .map_err(|e| CollabError::Transport(format!("read spec uds header: {e}")))?;
    let (kind, flags, payload_len) = decode_header(&header)?;
    if kind != MeshFrameKind::SpecDraftVerify || payload_len > MAX_SPEC_DRAFT_FRAME_BYTES {
        return Err(CollabError::Transport(
            "unexpected spec uds response frame".to_owned(),
        ));
    }
    let mut payload = Vec::with_capacity(payload_len.min(FRAME_READ_CHUNK_BYTES));
    let mut remaining = payload_len;
    let mut buf = [0u8; FRAME_READ_CHUNK_BYTES];
    while remaining > 0 {
        let chunk = remaining.min(buf.len());
        stream
            .read_exact(&mut buf[..chunk])
            .map_err(|e| CollabError::Transport(format!("read spec uds payload: {e}")))?;
        payload.extend_from_slice(&buf[..chunk]);
        remaining -= chunk;
    }
    let frame = MeshFrame {
        kind,
        flags,
        payload,
    };
    let _resp = validate_spec_verify_reply_frame(&frame)?;
    Ok(frame)
}

/// Bridges `sharbh/mesh/1` `SpecDraftVerify` frames onto a local `0o600` verifier UDS socket
/// without requiring `--worker-sock`.
#[derive(Debug)]
pub struct SpecBridgeMeshFrameHandler {
    spec_sock: PathBuf,
    relay_ledger: Option<RelayUsageLedger>,
    allow_relay_bulk: bool,
}

impl SpecBridgeMeshFrameHandler {
    /// Creates a speculative verifier bridge targeting `spec_sock`.
    pub fn new(
        spec_sock: PathBuf,
        relay_ledger: Option<RelayUsageLedger>,
        allow_relay_bulk: bool,
    ) -> Self {
        Self {
            spec_sock,
            relay_ledger,
            allow_relay_bulk,
        }
    }
}

impl MeshFrameHandler for SpecBridgeMeshFrameHandler {
    fn handle_frame(
        &self,
        remote_peer: [u8; 32],
        frame: MeshFrame,
        leases: &MeshLeaseTracker,
    ) -> MeshFrame {
        if frame.kind != MeshFrameKind::SpecDraftVerify {
            return DefaultMeshFrameHandler.handle_frame(remote_peer, frame, leases);
        }
        if let Err(reason) = validate_spec_draft_verify_request(frame.flags, &frame.payload) {
            return deny_spec_draft_verify(reason);
        }
        #[cfg(unix)]
        {
            if let Some(ref ledger) = self.relay_ledger
                && ledger
                    .check_and_record(
                        frame.payload.len() as u64,
                        &current_utc_day(),
                        self.allow_relay_bulk,
                    )
                    .is_err()
            {
                return deny_spec_draft_verify(HoldReason::RelayCapExceeded);
            }
            match forward_spec_uds(&self.spec_sock, &frame) {
                Ok(resp) => {
                    if let Some(ref ledger) = self.relay_ledger
                        && ledger
                            .check_and_record(
                                resp.payload.len() as u64,
                                &current_utc_day(),
                                self.allow_relay_bulk,
                            )
                            .is_err()
                    {
                        return deny_spec_draft_verify(HoldReason::RelayCapExceeded);
                    }
                    resp
                }
                Err(_) => deny_spec_draft_verify(HoldReason::PlatformUnavailable),
            }
        }
        #[cfg(not(unix))]
        {
            deny_spec_draft_verify(HoldReason::PlatformUnavailable)
        }
    }
}

/// Sends one validated `SpecDraftVerify` (`0x07`) frame over `sharbh/mesh/1`.
pub async fn send_spec_draft_verify(
    conn: &Connection,
    flags: u16,
    payload: Vec<u8>,
) -> Result<SpecVerifyBatchResp, CollabError> {
    if validate_spec_draft_verify_request(flags, &payload).is_err() {
        return Err(CollabError::Transport(
            "invalid SpecDraftVerify request payload".to_owned(),
        ));
    }
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| CollabError::Transport(format!("open SpecDraftVerify stream: {e}")))?;
    write_mesh_frame(
        &mut send,
        &MeshFrame {
            kind: MeshFrameKind::SpecDraftVerify,
            flags,
            payload,
        },
    )
    .await?;
    let _ = send.finish();
    let resp_frame = read_mesh_frame(&mut recv).await?;
    validate_spec_verify_reply_frame(&resp_frame)
}

/// Validates and binds a private (`0o600`) local `SRXM` speculative proxy UDS socket.
#[cfg(unix)]
pub fn bind_spec_proxy_uds(sock_path: &Path) -> Result<tokio::net::UnixListener, CollabError> {
    bind_tensor_proxy_uds(sock_path)
}

#[cfg(unix)]
async fn read_spec_uds_frame_async(
    stream: &mut tokio::net::UnixStream,
) -> Result<MeshFrame, CollabError> {
    use tokio::io::AsyncReadExt;

    let mut header = [0u8; MESH_HEADER_LEN];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| CollabError::Transport(format!("read spec proxy header: {e}")))?;
    let (kind, flags, payload_len) = decode_header(&header)?;
    if kind != MeshFrameKind::SpecDraftVerify || payload_len > MAX_SPEC_DRAFT_FRAME_BYTES {
        return Err(CollabError::Transport(
            "unexpected spec proxy request frame".to_owned(),
        ));
    }
    let mut payload = Vec::with_capacity(payload_len.min(FRAME_READ_CHUNK_BYTES));
    let mut remaining = payload_len;
    let mut chunk = [0u8; FRAME_READ_CHUNK_BYTES];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        stream
            .read_exact(&mut chunk[..want])
            .await
            .map_err(|e| CollabError::Transport(format!("read spec proxy payload: {e}")))?;
        payload.extend_from_slice(&chunk[..want]);
        remaining -= want;
    }
    Ok(MeshFrame {
        kind,
        flags,
        payload,
    })
}

#[cfg(unix)]
async fn write_spec_uds_frame_async(
    stream: &mut tokio::net::UnixStream,
    frame: &MeshFrame,
) -> Result<(), CollabError> {
    use tokio::io::AsyncWriteExt;

    let bytes = encode_mesh_frame(frame)?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| CollabError::Transport(format!("write spec proxy frame: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| CollabError::Transport(format!("flush spec proxy frame: {e}")))
}

#[cfg(unix)]
async fn forward_spec_proxy_over_quic(
    node: &crate::iroh::IrohBlobNode,
    peer_addr: &iroh::EndpointAddr,
    cached_conn: &mut Option<Connection>,
    req: &MeshFrame,
) -> Result<MeshFrame, CollabError> {
    let (mut send, mut recv) = match cached_conn {
        Some(conn) => match conn.open_bi().await {
            Ok(pair) => pair,
            Err(_) => {
                let fresh = node.connect_mesh(peer_addr.clone()).await?;
                let pair = fresh
                    .open_bi()
                    .await
                    .map_err(|e| CollabError::Transport(format!("open mesh spec stream: {e}")))?;
                *cached_conn = Some(fresh);
                pair
            }
        },
        None => {
            let fresh = node.connect_mesh(peer_addr.clone()).await?;
            let pair = fresh
                .open_bi()
                .await
                .map_err(|e| CollabError::Transport(format!("open mesh spec stream: {e}")))?;
            *cached_conn = Some(fresh);
            pair
        }
    };
    write_mesh_frame(&mut send, req).await?;
    let _ = send.finish();
    read_mesh_frame(&mut recv).await
}

/// Proxies local synchronous `SRXM` `SpecDraftVerify` UDS requests onto an authenticated
/// `sharbh/mesh/1` QUIC peer.
#[cfg(unix)]
/// Proxies local synchronous `SRXM` `SpecDraftVerify` UDS requests onto an authenticated
/// `sharbh/mesh/1` QUIC peer without enforcing relay byte caps.
#[cfg(unix)]
pub async fn serve_spec_proxy_listener(
    listener: tokio::net::UnixListener,
    sock_path: PathBuf,
    node: Arc<crate::iroh::IrohBlobNode>,
    peer_addr: iroh::EndpointAddr,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), CollabError> {
    serve_spec_proxy_listener_with_relay(
        listener, sock_path, node, peer_addr, shutdown, None, false,
    )
    .await
}

/// Proxies local synchronous `SRXM` `SpecDraftVerify` UDS requests onto an authenticated
/// `sharbh/mesh/1` QUIC peer, optionally enforcing [`RelayUsageLedger`] caps under `InternetRelay`.
#[cfg(unix)]
pub async fn serve_spec_proxy_listener_with_relay(
    listener: tokio::net::UnixListener,
    sock_path: PathBuf,
    node: Arc<crate::iroh::IrohBlobNode>,
    peer_addr: iroh::EndpointAddr,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    relay_ledger: Option<RelayUsageLedger>,
    allow_relay_bulk: bool,
) -> Result<(), CollabError> {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    let io_timeout = Duration::from_secs(30);
    let mut cached_conn: Option<Connection> = None;

    while !shutdown.load(Ordering::Acquire) {
        let accept = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
        let Ok(Ok((mut stream, _))) = accept else {
            continue;
        };
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let req =
            match tokio::time::timeout(io_timeout, read_spec_uds_frame_async(&mut stream)).await {
                Ok(Ok(frame)) => frame,
                _ => continue,
            };
        let resp = match validate_spec_draft_verify_request(req.flags, &req.payload) {
            Err(reason) => deny_spec_draft_verify(reason),
            Ok(()) => {
                let req_capped = relay_ledger.as_ref().is_some_and(|ledger| {
                    ledger
                        .check_and_record(
                            req.payload.len() as u64,
                            &current_utc_day(),
                            allow_relay_bulk,
                        )
                        .is_err()
                });
                if req_capped {
                    deny_spec_draft_verify(HoldReason::RelayCapExceeded)
                } else {
                    match tokio::time::timeout(
                        io_timeout,
                        forward_spec_proxy_over_quic(&node, &peer_addr, &mut cached_conn, &req),
                    )
                    .await
                    {
                        Ok(Ok(frame)) if validate_spec_verify_reply_frame(&frame).is_ok() => {
                            let resp_capped = relay_ledger.as_ref().is_some_and(|ledger| {
                                ledger
                                    .check_and_record(
                                        frame.payload.len() as u64,
                                        &current_utc_day(),
                                        allow_relay_bulk,
                                    )
                                    .is_err()
                            });
                            if resp_capped {
                                deny_spec_draft_verify(HoldReason::RelayCapExceeded)
                            } else {
                                frame
                            }
                        }
                        _ => {
                            cached_conn = None;
                            deny_spec_draft_verify(HoldReason::PlatformUnavailable)
                        }
                    }
                }
            }
        };
        let _ =
            tokio::time::timeout(io_timeout, write_spec_uds_frame_async(&mut stream, &resp)).await;
    }

    if let Ok(meta) = fs::symlink_metadata(&sock_path)
        && !meta.file_type().is_symlink()
        && !meta.file_type().is_dir()
    {
        let _ = fs::remove_file(&sock_path);
    }
    Ok(())
}

/// Built-in fail-closed handler implementing `CapacityProbe`, `TryReserve`, `Heartbeat`, and `Cancel`.
#[derive(Debug, Default)]
pub struct DefaultMeshFrameHandler;

impl MeshFrameHandler for DefaultMeshFrameHandler {
    fn handle_frame(
        &self,
        remote_peer: [u8; 32],
        frame: MeshFrame,
        leases: &MeshLeaseTracker,
    ) -> MeshFrame {
        let now_ms = current_unix_ms();
        match frame.kind {
            MeshFrameKind::CapacityProbe => {
                let probe_id = serde_json::from_slice::<CapacityProbeReq>(&frame.payload)
                    .map(|r| r.probe_id)
                    .unwrap_or([0u8; 16]);
                let resp = CapacityProbeResp {
                    probe_id,
                    free_ram_mib: 0,
                    free_vram_mib: 0,
                    gpu_backend: "none".to_owned(),
                    donor_profile: DonorProfile::Off,
                    pressure_level: PressureLevel::Nominal,
                    cooldown_remaining_ms: 0,
                    prefix_warm: false,
                };
                let payload = serde_json::to_vec(&resp).unwrap_or_default();
                MeshFrame {
                    kind: MeshFrameKind::CapacityProbe,
                    flags: 1,
                    payload,
                }
            }
            MeshFrameKind::TryReserve => {
                match serde_json::from_slice::<TryReserveReq>(&frame.payload) {
                    Ok(req) => {
                        if let Err(reason) = validate_try_reserve_req(&req) {
                            return deny_try_reserve(req.lease_id, reason);
                        }
                        if !leases.try_register_for_peer(remote_peer, req.lease_id, now_ms) {
                            return deny_try_reserve(req.lease_id, HoldReason::PoolSaturated);
                        }
                        let resp = TryReserveResp {
                            lease_id: req.lease_id,
                            granted: true,
                            hold_reason: None,
                            cooldown_remaining_ms: 0,
                        };
                        MeshFrame {
                            kind: MeshFrameKind::TryReserve,
                            flags: 1,
                            payload: serde_json::to_vec(&resp).unwrap_or_default(),
                        }
                    }
                    Err(_) => deny_try_reserve([0u8; 16], HoldReason::PolicyDenied),
                }
            }
            MeshFrameKind::Heartbeat => {
                let ok = if frame.payload.len() == 16 {
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&frame.payload);
                    leases.heartbeat_for_peer(remote_peer, id, now_ms)
                } else {
                    false
                };
                MeshFrame {
                    kind: MeshFrameKind::Heartbeat,
                    flags: u16::from(ok),
                    payload: Vec::new(),
                }
            }
            MeshFrameKind::Cancel => {
                let ok = if frame.payload.len() == 16 {
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&frame.payload);
                    leases.cancel_for_peer(remote_peer, id)
                } else {
                    false
                };
                MeshFrame {
                    kind: MeshFrameKind::Cancel,
                    flags: u16::from(ok),
                    payload: Vec::new(),
                }
            }
            MeshFrameKind::SpecDraftVerify => {
                if let Ok(req) = serde_json::from_slice::<SpecDraftBatchReq>(&frame.payload) {
                    let resp = SpecVerifyBatchResp {
                        session_id: req.session_id,
                        round_seq: req.round_seq,
                        accepted_count: 0,
                        bonus_token: None,
                        hold_reason: Some(HoldReason::PlatformUnavailable),
                    };
                    MeshFrame {
                        kind: MeshFrameKind::SpecDraftVerify,
                        flags: 0,
                        payload: serde_json::to_vec(&resp).unwrap_or_default(),
                    }
                } else {
                    MeshFrame {
                        kind: MeshFrameKind::TrailerOrAbort,
                        flags: 1,
                        payload: br#"{"hold":"PolicyDenied"}"#.to_vec(),
                    }
                }
            }
            MeshFrameKind::JobSubmit
            | MeshFrameKind::InferStream
            | MeshFrameKind::TrailerOrAbort => MeshFrame {
                kind: MeshFrameKind::TrailerOrAbort,
                flags: 1,
                payload: br#"{"hold":"PolicyDenied"}"#.to_vec(),
            },
        }
    }
}

/// `iroh::protocol::ProtocolHandler` serving `sharbh/mesh/1` with strict paired-peer gating.
#[derive(Debug, Clone)]
pub struct MeshProtocolHandler {
    leases: Arc<MeshLeaseTracker>,
    allowed_peers: Arc<Mutex<Option<BTreeSet<[u8; 32]>>>>,
    handler: Arc<dyn MeshFrameHandler>,
}

impl MeshProtocolHandler {
    /// Creates a new protocol handler with optional pre-paired Ed25519 peer allowlist.
    ///
    /// Pass `Some(allowlist)` to enforce strict paired-only admission (zero `TOFU`).
    pub fn new(
        leases: Arc<MeshLeaseTracker>,
        allowed_peers: Option<BTreeSet<[u8; 32]>>,
        handler: Arc<dyn MeshFrameHandler>,
    ) -> Self {
        Self {
            leases,
            allowed_peers: Arc::new(Mutex::new(allowed_peers)),
            handler,
        }
    }

    /// Returns a reference to the shared active lease tracker.
    pub fn leases(&self) -> &Arc<MeshLeaseTracker> {
        &self.leases
    }

    /// Adds a paired peer Ed25519 public key to the allowlist.
    pub fn allow_peer(&self, peer_id: [u8; 32]) {
        if peer_id == [0u8; 32] {
            return;
        }
        if let Ok(mut guard) = self.allowed_peers.lock() {
            let set = guard.get_or_insert_with(BTreeSet::new);
            if set.len() < MAX_ALLOWED_MESH_PEERS || set.contains(&peer_id) {
                set.insert(peer_id);
            }
        }
    }

    fn is_peer_allowed(&self, peer_id: &[u8; 32]) -> bool {
        match self.allowed_peers.lock() {
            Ok(guard) => match guard.as_ref() {
                Some(set) => set.contains(peer_id),
                None => true,
            },
            Err(_) => false,
        }
    }
}

const MAX_CONCURRENT_MESH_STREAMS_PER_CONN: usize = 64;
const MESH_STREAM_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl ProtocolHandler for MeshProtocolHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote_id = *connection.remote_id().as_bytes();
        if !self.is_peer_allowed(&remote_id) {
            connection.close(1u32.into(), b"unpaired_peer");
            return Ok(());
        }
        let permits = Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_MESH_STREAMS_PER_CONN,
        ));
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let Ok(permit) = permits.clone().acquire_owned().await else {
                let _ = send.finish();
                break;
            };
            let handler = self.handler.clone();
            let leases = self.leases.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let frame =
                    match tokio::time::timeout(MESH_STREAM_IO_TIMEOUT, read_mesh_frame(&mut recv))
                        .await
                    {
                        Ok(Ok(f)) => f,
                        Ok(Err(_)) | Err(_) => {
                            let _ = send.finish();
                            return;
                        }
                    };
                let resp = handler.handle_frame(remote_id, frame, &leases);
                let _ = tokio::time::timeout(
                    MESH_STREAM_IO_TIMEOUT,
                    write_mesh_frame(&mut send, &resp),
                )
                .await;
                let _ = send.finish();
            });
        }
        Ok(())
    }
}

/// Flushes and closes `staged_file` BEFORE signaling `srxd` via `CMD_MESH_VERIFY_STAGED_BLOB`.
#[cfg(unix)]
pub fn notify_staged_blob_ready(
    worker_sock: &Path,
    staged_file: File,
    payload_json: Vec<u8>,
) -> Result<Vec<u8>, CollabError> {
    staged_file
        .sync_all()
        .map_err(|e| CollabError::Io(format!("sync staged blob: {e}")))?;
    drop(staged_file);
    let mut client =
        srx_proto::LocalRpcClient::connect(worker_sock, srx_proto::SocketPlane::Worker)
            .map_err(|e| CollabError::Transport(format!("connect worker socket: {e}")))?;
    client
        .call_raw(
            srx_proto::rpc_kind::CMD_MESH_VERIFY_STAGED_BLOB,
            payload_json,
        )
        .map_err(|e| CollabError::Transport(format!("CMD_MESH_VERIFY_STAGED_BLOB: {e}")))
}

/// Non-Unix stub returning an explicit unsupported error.
#[cfg(not(unix))]
pub fn notify_staged_blob_ready(
    _worker_sock: &Path,
    staged_file: File,
    _payload_json: Vec<u8>,
) -> Result<Vec<u8>, CollabError> {
    staged_file
        .sync_all()
        .map_err(|e| CollabError::Io(format!("sync staged blob: {e}")))?;
    drop(staged_file);
    Err(CollabError::Transport(
        "UDS staged blob notification requires Unix".to_owned(),
    ))
}

/// Binary header magic for `sharbh/tensor/1` frames.
pub const TENSOR_FRAME_MAGIC: [u8; 4] = *b"SRXT";

/// Protocol version for `sharbh/tensor/1` frames.
pub const TENSOR_FRAME_VERSION: u8 = 1;

/// Binary header size for `sharbh/tensor/1` frames:
/// `[magic: 4B "SRXT"][ver: u8 = 1][kind: u8][flags: u16 BE][len: u32 BE]`.
pub const TENSOR_HEADER_LEN: usize = 12;

/// Maximum activation or stage payload size on `sharbh/tensor/1` (`32 MiB`).
pub const MAX_TENSOR_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Discriminant for `sharbh/tensor/1` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TensorFrameKind {
    StageInit = 0x00,
    ActivationChunk = 0x01,
    FinalLogits = 0x02,
    Abort = 0x03,
}

/// Single framed message on the `sharbh/tensor/1` ALPN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorFrame {
    pub kind: TensorFrameKind,
    pub flags: u16,
    pub payload: Vec<u8>,
}

/// Parses a `sharbh/tensor/1` frame `kind` discriminant byte.
pub const fn tensor_frame_kind_from_byte(byte: u8) -> Option<TensorFrameKind> {
    match byte {
        0x00 => Some(TensorFrameKind::StageInit),
        0x01 => Some(TensorFrameKind::ActivationChunk),
        0x02 => Some(TensorFrameKind::FinalLogits),
        0x03 => Some(TensorFrameKind::Abort),
        _ => None,
    }
}

fn validate_tensor_payload_len(len: usize) -> Result<(), CollabError> {
    if len > MAX_TENSOR_FRAME_BYTES {
        return Err(CollabError::Transport(format!(
            "tensor frame payload {len} exceeds cap {MAX_TENSOR_FRAME_BYTES}"
        )));
    }
    Ok(())
}

fn decode_tensor_header(
    header: &[u8; TENSOR_HEADER_LEN],
) -> Result<(TensorFrameKind, u16, usize), CollabError> {
    if header[0..4] != TENSOR_FRAME_MAGIC {
        return Err(CollabError::Transport(
            "invalid tensor frame magic".to_owned(),
        ));
    }
    if header[4] != TENSOR_FRAME_VERSION {
        return Err(CollabError::Transport(format!(
            "unsupported tensor frame version {}",
            header[4]
        )));
    }
    let kind = tensor_frame_kind_from_byte(header[5]).ok_or_else(|| {
        CollabError::Transport(format!("unknown tensor frame kind {:#04x}", header[5]))
    })?;
    let flags = u16::from_be_bytes([header[6], header[7]]);
    let payload_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    validate_tensor_payload_len(payload_len)?;
    Ok((kind, flags, payload_len))
}

/// Encodes one [`TensorFrame`] into its `sharbh/tensor/1` binary wire format.
pub fn encode_tensor_frame(frame: &TensorFrame) -> Result<Vec<u8>, CollabError> {
    validate_tensor_payload_len(frame.payload.len())?;
    let len_u32 = u32::try_from(frame.payload.len())
        .map_err(|_| CollabError::Transport("tensor frame payload exceeds u32".to_owned()))?;
    let total = TENSOR_HEADER_LEN
        .checked_add(frame.payload.len())
        .ok_or_else(|| CollabError::Transport("tensor frame size overflow".to_owned()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&TENSOR_FRAME_MAGIC);
    out.push(TENSOR_FRAME_VERSION);
    out.push(frame.kind as u8);
    out.extend_from_slice(&frame.flags.to_be_bytes());
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

/// Decodes one complete `sharbh/tensor/1` frame from `bytes`.
pub fn decode_tensor_frame(bytes: &[u8]) -> Result<TensorFrame, CollabError> {
    if bytes.len() < TENSOR_HEADER_LEN {
        return Err(CollabError::Transport(
            "truncated tensor frame header".to_owned(),
        ));
    }
    let header: [u8; TENSOR_HEADER_LEN] = bytes[..TENSOR_HEADER_LEN]
        .try_into()
        .map_err(|_| CollabError::Transport("truncated tensor frame header".to_owned()))?;
    let (kind, flags, payload_len) = decode_tensor_header(&header)?;
    let expected = TENSOR_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| CollabError::Transport("tensor frame length overflow".to_owned()))?;
    if bytes.len() != expected {
        return Err(CollabError::Transport(format!(
            "tensor frame length mismatch: expected {expected}, got {}",
            bytes.len()
        )));
    }
    Ok(TensorFrame {
        kind,
        flags,
        payload: bytes[TENSOR_HEADER_LEN..].to_vec(),
    })
}

/// Writes one framed `sharbh/tensor/1` message onto an `iroh` QUIC [`SendStream`].
pub async fn write_tensor_frame(
    send: &mut SendStream,
    frame: &TensorFrame,
) -> Result<(), CollabError> {
    let wire = encode_tensor_frame(frame)?;
    send.write_all(&wire)
        .await
        .map_err(|e| CollabError::Transport(format!("write tensor frame: {e}")))
}

/// Reads one framed `sharbh/tensor/1` message from an `iroh` QUIC [`RecvStream`].
///
/// Validates header magic, version, kind, and payload cap and reads incrementally in bounded chunks.
pub async fn read_tensor_frame(recv: &mut RecvStream) -> Result<TensorFrame, CollabError> {
    let mut header = [0u8; TENSOR_HEADER_LEN];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| CollabError::Transport(format!("read tensor header: {e}")))?;
    let (kind, flags, payload_len) = decode_tensor_header(&header)?;
    let payload = read_exact_chunked(recv, payload_len, "tensor").await?;
    Ok(TensorFrame {
        kind,
        flags,
        payload,
    })
}

/// Dispatches decoded `sharbh/tensor/1` request frames to a response frame.
pub trait TensorFrameHandler: fmt::Debug + Send + Sync + 'static {
    fn handle_frame(&self, peer_id: [u8; 32], frame: TensorFrame) -> TensorFrame;
}

/// Built-in handler validating `StageInit` plans and acknowledging `ActivationChunk` frames.
#[derive(Debug, Default)]
pub struct DefaultTensorFrameHandler;

impl TensorFrameHandler for DefaultTensorFrameHandler {
    fn handle_frame(&self, _peer_id: [u8; 32], frame: TensorFrame) -> TensorFrame {
        match frame.kind {
            TensorFrameKind::StageInit => {
                if frame.payload.len() > MAX_TENSOR_STAGE_INIT_BYTES {
                    return TensorFrame {
                        kind: TensorFrameKind::Abort,
                        flags: 1,
                        payload: br#"{"hold":"PolicyDenied"}"#.to_vec(),
                    };
                }
                match serde_json::from_slice::<PipelineStagePlan>(&frame.payload) {
                    Ok(plan)
                        if plan.stage_count > 0
                            && plan.stage_index < plan.stage_count
                            && plan.start_layer < plan.end_layer
                            && plan.owns_embedding == (plan.stage_index == 0)
                            && (plan.owns_lm_head
                                == (plan.stage_index + 1 == plan.stage_count)
                                || (plan.stage_count >= 2
                                    && plan.owns_lm_head == (plan.stage_index == 0))) =>
                    {
                        match serde_json::to_vec(&plan) {
                            Ok(canonical) => TensorFrame {
                                kind: TensorFrameKind::StageInit,
                                flags: 1,
                                payload: canonical,
                            },
                            Err(_) => TensorFrame {
                                kind: TensorFrameKind::Abort,
                                flags: 1,
                                payload: br#"{"hold":"PolicyDenied"}"#.to_vec(),
                            },
                        }
                    }
                    _ => TensorFrame {
                        kind: TensorFrameKind::Abort,
                        flags: 1,
                        payload: br#"{"hold":"PolicyDenied"}"#.to_vec(),
                    },
                }
            }
            TensorFrameKind::ActivationChunk => {
                let len_be = u32::try_from(frame.payload.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes();
                TensorFrame {
                    kind: TensorFrameKind::ActivationChunk,
                    flags: 1,
                    payload: len_be.to_vec(),
                }
            }
            TensorFrameKind::FinalLogits | TensorFrameKind::Abort => TensorFrame {
                kind: TensorFrameKind::Abort,
                flags: 1,
                payload: br#"{"hold":"PolicyDenied"}"#.to_vec(),
            },
        }
    }
}

/// `16`-byte little-endian header length for quantized activation payloads on `sharbh/tensor/1`.
pub const TENSOR_ACTIVATION_HEADER_LEN: usize = 16;

/// Validates a `sharbh/tensor/1` `ActivationChunk` binary payload header and finite positive scales.
pub fn validate_tensor_activation_payload(
    payload: &[u8],
) -> Result<ActivationQuantHeader, CollabError> {
    if payload.len() < TENSOR_ACTIVATION_HEADER_LEN {
        return Err(CollabError::Transport(
            "truncated tensor activation header".to_owned(),
        ));
    }
    if payload.len() > MAX_TENSOR_FRAME_BYTES {
        return Err(CollabError::Transport(format!(
            "tensor activation payload {} exceeds cap {MAX_TENSOR_FRAME_BYTES}",
            payload.len()
        )));
    }
    let seq_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let hidden_dim = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let group_size = u16::from_le_bytes([payload[8], payload[9]]);
    let stage_index = u16::from_le_bytes([payload[10], payload[11]]);
    let scales_count = u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]);

    let gs = usize::from(group_size);
    if gs == 0 {
        return Err(CollabError::Transport(
            "tensor activation group_size must be > 0".to_owned(),
        ));
    }
    let expected_elems = usize::try_from(seq_len)
        .ok()
        .and_then(|s| {
            usize::try_from(hidden_dim)
                .ok()
                .and_then(|h| s.checked_mul(h))
        })
        .ok_or_else(|| CollabError::Transport("tensor activation shape overflow".to_owned()))?;
    let expected_groups = expected_elems.div_ceil(gs);
    if usize::try_from(scales_count).ok() != Some(expected_groups) {
        return Err(CollabError::Transport(
            "tensor activation scales_count mismatch".to_owned(),
        ));
    }
    let scale_bytes = expected_groups
        .checked_mul(4)
        .ok_or_else(|| CollabError::Transport("tensor activation scales overflow".to_owned()))?;
    let expected_len = TENSOR_ACTIVATION_HEADER_LEN
        .checked_add(scale_bytes)
        .and_then(|v| v.checked_add(expected_elems))
        .ok_or_else(|| CollabError::Transport("tensor activation length overflow".to_owned()))?;
    if payload.len() != expected_len {
        return Err(CollabError::Transport(format!(
            "tensor activation length mismatch: expected {expected_len}, got {}",
            payload.len()
        )));
    }
    let scales_end = TENSOR_ACTIVATION_HEADER_LEN + scale_bytes;
    for &chunk in payload[TENSOR_ACTIVATION_HEADER_LEN..scales_end]
        .as_chunks::<4>()
        .0
    {
        let scale = f32::from_le_bytes(chunk);
        if !scale.is_finite() || scale <= 0.0 {
            return Err(CollabError::Transport(
                "tensor activation scale must be finite and > 0".to_owned(),
            ));
        }
    }
    Ok(ActivationQuantHeader {
        seq_len,
        hidden_dim,
        group_size,
        stage_index,
        scales_count,
    })
}

/// Fail-closed `sharbh/tensor/1` handler validating `StageInit` and `ActivationChunk` headers.
#[derive(Debug, Default)]
pub struct PipelineTensorFrameHandler;

impl TensorFrameHandler for PipelineTensorFrameHandler {
    fn handle_frame(&self, peer_id: [u8; 32], frame: TensorFrame) -> TensorFrame {
        match frame.kind {
            TensorFrameKind::StageInit => DefaultTensorFrameHandler.handle_frame(peer_id, frame),
            TensorFrameKind::ActivationChunk => {
                match validate_tensor_activation_payload(&frame.payload) {
                    Ok(hdr) => TensorFrame {
                        kind: TensorFrameKind::ActivationChunk,
                        flags: 1,
                        payload: hdr.stage_index.to_be_bytes().to_vec(),
                    },
                    Err(_) => TensorFrame {
                        kind: TensorFrameKind::Abort,
                        flags: 1,
                        payload: br#"{"hold":"PolicyDenied"}"#.to_vec(),
                    },
                }
            }
            TensorFrameKind::FinalLogits | TensorFrameKind::Abort => TensorFrame {
                kind: TensorFrameKind::Abort,
                flags: 1,
                payload: br#"{"hold":"PolicyDenied"}"#.to_vec(),
            },
        }
    }
}

/// Bridges authenticated `sharbh/tensor/1` frames to a local `SRXT` stage-worker UDS socket.
///
/// Pre-validates `StageInit` plans and `ActivationChunk` headers before touching UDS so malformed
/// frames fail closed inside `srx-mesh` without waking `srx-llm-local`.
#[derive(Debug)]
pub struct StageWorkerBridgeTensorFrameHandler {
    tensor_sock: PathBuf,
}

impl StageWorkerBridgeTensorFrameHandler {
    /// Creates a bridge handler targeting a local `SRXT` stage-worker Unix domain socket.
    pub fn new(tensor_sock: PathBuf) -> Self {
        Self { tensor_sock }
    }

    #[cfg(unix)]
    fn forward_tensor_uds(&self, frame: &TensorFrame) -> Result<TensorFrame, CollabError> {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        validate_worker_sock_path(&self.tensor_sock)?;
        let wire = encode_tensor_frame(frame)?;
        let mut stream = UnixStream::connect(&self.tensor_sock)
            .map_err(|e| CollabError::Transport(format!("connect tensor socket: {e}")))?;
        let timeout = Duration::from_secs(30);
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        stream
            .write_all(&wire)
            .map_err(|e| CollabError::Transport(format!("write tensor uds frame: {e}")))?;
        stream
            .flush()
            .map_err(|e| CollabError::Transport(format!("flush tensor uds frame: {e}")))?;

        let mut header = [0u8; TENSOR_HEADER_LEN];
        stream
            .read_exact(&mut header)
            .map_err(|e| CollabError::Transport(format!("read tensor uds header: {e}")))?;
        let (kind, flags, payload_len) = decode_tensor_header(&header)?;
        let mut payload = Vec::with_capacity(payload_len.min(FRAME_READ_CHUNK_BYTES));
        let mut remaining = payload_len;
        let mut buf = [0u8; FRAME_READ_CHUNK_BYTES];
        while remaining > 0 {
            let chunk = remaining.min(buf.len());
            stream
                .read_exact(&mut buf[..chunk])
                .map_err(|e| CollabError::Transport(format!("read tensor uds payload: {e}")))?;
            payload.extend_from_slice(&buf[..chunk]);
            remaining -= chunk;
        }
        Ok(TensorFrame {
            kind,
            flags,
            payload,
        })
    }
}

fn tensor_abort(reason: &str) -> TensorFrame {
    let payload = serde_json::json!({ "hold": reason });
    TensorFrame {
        kind: TensorFrameKind::Abort,
        flags: 1,
        payload: serde_json::to_vec(&payload).unwrap_or_default(),
    }
}

impl TensorFrameHandler for StageWorkerBridgeTensorFrameHandler {
    fn handle_frame(&self, peer_id: [u8; 32], frame: TensorFrame) -> TensorFrame {
        match frame.kind {
            TensorFrameKind::StageInit => {
                let checked = DefaultTensorFrameHandler.handle_frame(peer_id, frame);
                if checked.kind != TensorFrameKind::StageInit {
                    return checked;
                }
                #[cfg(unix)]
                {
                    match self.forward_tensor_uds(&checked) {
                        Ok(resp)
                            if (resp.kind == TensorFrameKind::StageInit && resp.flags == 1)
                                || resp.kind == TensorFrameKind::Abort =>
                        {
                            resp
                        }
                        _ => tensor_abort("PlatformUnavailable"),
                    }
                }
                #[cfg(not(unix))]
                {
                    tensor_abort("PlatformUnavailable")
                }
            }
            TensorFrameKind::ActivationChunk => {
                if validate_tensor_activation_payload(&frame.payload).is_err() {
                    return tensor_abort("PolicyDenied");
                }
                #[cfg(unix)]
                {
                    match self.forward_tensor_uds(&frame) {
                        Ok(resp) => match resp.kind {
                            TensorFrameKind::ActivationChunk => {
                                if validate_tensor_activation_payload(&resp.payload).is_ok() {
                                    resp
                                } else {
                                    tensor_abort("PlatformUnavailable")
                                }
                            }
                            TensorFrameKind::FinalLogits | TensorFrameKind::Abort => resp,
                            TensorFrameKind::StageInit => tensor_abort("PlatformUnavailable"),
                        },
                        Err(_) => tensor_abort("PlatformUnavailable"),
                    }
                }
                #[cfg(not(unix))]
                {
                    tensor_abort("PlatformUnavailable")
                }
            }
            TensorFrameKind::FinalLogits | TensorFrameKind::Abort => tensor_abort("PolicyDenied"),
        }
    }
}

/// Sends a `StageInit` handshake over `sharbh/tensor/1` and checks canonical plan echo.
pub async fn send_tensor_stage_init(
    conn: &Connection,
    plan: &PipelineStagePlan,
) -> Result<PipelineStagePlan, CollabError> {
    let payload = serde_json::to_vec(plan)
        .map_err(|e| CollabError::Transport(format!("encode StageInit plan: {e}")))?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| CollabError::Transport(format!("open tensor StageInit stream: {e}")))?;
    write_tensor_frame(
        &mut send,
        &TensorFrame {
            kind: TensorFrameKind::StageInit,
            flags: 0,
            payload,
        },
    )
    .await?;
    let _ = send.finish();
    let resp = read_tensor_frame(&mut recv).await?;
    if resp.kind != TensorFrameKind::StageInit || resp.flags != 1 {
        return Err(CollabError::Transport(format!(
            "StageInit rejected: {:?}",
            String::from_utf8_lossy(&resp.payload)
        )));
    }
    let echoed: PipelineStagePlan = serde_json::from_slice(&resp.payload)
        .map_err(|e| CollabError::Transport(format!("decode echoed StageInit plan: {e}")))?;
    if echoed != *plan {
        return Err(CollabError::Transport(
            "StageInit echoed plan mismatch".to_owned(),
        ));
    }
    Ok(echoed)
}

/// Sends one validated quantized `ActivationChunk` over `sharbh/tensor/1` and returns the stage reply.
pub async fn send_tensor_activation(
    conn: &Connection,
    activation_wire: Vec<u8>,
) -> Result<TensorFrame, CollabError> {
    let _ = validate_tensor_activation_payload(&activation_wire)?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| CollabError::Transport(format!("open tensor activation stream: {e}")))?;
    write_tensor_frame(
        &mut send,
        &TensorFrame {
            kind: TensorFrameKind::ActivationChunk,
            flags: 0,
            payload: activation_wire,
        },
    )
    .await?;
    let _ = send.finish();
    let resp = read_tensor_frame(&mut recv).await?;
    match resp.kind {
        TensorFrameKind::ActivationChunk | TensorFrameKind::FinalLogits => Ok(resp),
        TensorFrameKind::Abort | TensorFrameKind::StageInit => {
            Err(CollabError::Transport(format!(
                "tensor activation rejected: {:?}",
                String::from_utf8_lossy(&resp.payload)
            )))
        }
    }
}

/// Validates and binds a private (`0o600`) local `SRXT` UDS proxy socket.
#[cfg(unix)]
pub fn bind_tensor_proxy_uds(sock_path: &Path) -> Result<tokio::net::UnixListener, CollabError> {
    use std::io::ErrorKind;
    use std::os::unix::fs::PermissionsExt;

    if sock_path.as_os_str().is_empty()
        || sock_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || sock_path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(CollabError::Io(
            "invalid tensor proxy socket path".to_owned(),
        ));
    }
    match fs::symlink_metadata(sock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CollabError::Io(
                    "tensor proxy socket path must not be a symlink".to_owned(),
                ));
            }
            let _ = fs::remove_file(sock_path);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CollabError::Io(format!(
                "stat tensor proxy socket {}: {e}",
                sock_path.display()
            )));
        }
    }
    let listener = tokio::net::UnixListener::bind(sock_path).map_err(|e| {
        CollabError::Io(format!(
            "bind tensor proxy socket {}: {e}",
            sock_path.display()
        ))
    })?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| CollabError::Io(format!("chmod 0600 tensor proxy socket: {e}")))?;
    Ok(listener)
}

#[cfg(unix)]
async fn read_srxt_uds_frame_async(
    stream: &mut tokio::net::UnixStream,
) -> Result<TensorFrame, CollabError> {
    use tokio::io::AsyncReadExt;

    let mut header = [0u8; TENSOR_HEADER_LEN];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| CollabError::Transport(format!("read proxy SRXT header: {e}")))?;
    let (kind, flags, payload_len) = decode_tensor_header(&header)?;
    let mut payload = Vec::with_capacity(payload_len.min(64 * 1024));
    let mut remaining = payload_len;
    let mut chunk = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        stream
            .read_exact(&mut chunk[..want])
            .await
            .map_err(|e| CollabError::Transport(format!("read proxy SRXT payload: {e}")))?;
        payload.extend_from_slice(&chunk[..want]);
        remaining -= want;
    }
    Ok(TensorFrame {
        kind,
        flags,
        payload,
    })
}

#[cfg(unix)]
async fn write_srxt_uds_frame_async(
    stream: &mut tokio::net::UnixStream,
    frame: &TensorFrame,
) -> Result<(), CollabError> {
    use tokio::io::AsyncWriteExt;

    let bytes = encode_tensor_frame(frame)?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|e| CollabError::Transport(format!("write proxy SRXT frame: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| CollabError::Transport(format!("flush proxy SRXT frame: {e}")))
}

#[cfg(unix)]
async fn forward_proxy_frame_over_quic(
    node: &crate::iroh::IrohBlobNode,
    peer_addr: &iroh::EndpointAddr,
    cached_conn: &mut Option<Connection>,
    req: &TensorFrame,
) -> Result<TensorFrame, CollabError> {
    let (mut send, mut recv) = match cached_conn {
        Some(conn) => match conn.open_bi().await {
            Ok(pair) => pair,
            Err(_) => {
                let fresh = node.connect_tensor(peer_addr.clone()).await?;
                let pair = fresh
                    .open_bi()
                    .await
                    .map_err(|e| CollabError::Transport(format!("open tensor stream: {e}")))?;
                *cached_conn = Some(fresh);
                pair
            }
        },
        None => {
            let fresh = node.connect_tensor(peer_addr.clone()).await?;
            let pair = fresh
                .open_bi()
                .await
                .map_err(|e| CollabError::Transport(format!("open tensor stream: {e}")))?;
            *cached_conn = Some(fresh);
            pair
        }
    };
    write_tensor_frame(&mut send, req).await?;
    let _ = send.finish();
    read_tensor_frame(&mut recv).await
}

/// Proxies local synchronous `SRXT` UDS requests onto an authenticated `sharbh/tensor/1` QUIC peer.
#[cfg(unix)]
pub async fn serve_tensor_proxy_listener(
    listener: tokio::net::UnixListener,
    sock_path: PathBuf,
    node: Arc<crate::iroh::IrohBlobNode>,
    peer_addr: iroh::EndpointAddr,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), CollabError> {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    const MAX_STAGE_INIT_BYTES: usize = 4_096;
    let io_timeout = Duration::from_secs(30);
    let mut cached_conn: Option<Connection> = None;

    while !shutdown.load(Ordering::Acquire) {
        let accept = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
        let Ok(Ok((mut stream, _))) = accept else {
            continue;
        };
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let req =
            match tokio::time::timeout(io_timeout, read_srxt_uds_frame_async(&mut stream)).await {
                Ok(Ok(frame)) => frame,
                _ => continue,
            };
        let valid = match req.kind {
            TensorFrameKind::StageInit => {
                req.payload.len() <= MAX_STAGE_INIT_BYTES
                    && serde_json::from_slice::<PipelineStagePlan>(&req.payload).is_ok()
            }
            TensorFrameKind::ActivationChunk => {
                validate_tensor_activation_payload(&req.payload).is_ok()
            }
            TensorFrameKind::Abort => true,
            TensorFrameKind::FinalLogits => false,
        };
        let resp = if !valid {
            tensor_abort("PolicyDenied")
        } else {
            match tokio::time::timeout(
                io_timeout,
                forward_proxy_frame_over_quic(&node, &peer_addr, &mut cached_conn, &req),
            )
            .await
            {
                Ok(Ok(frame)) => frame,
                _ => {
                    cached_conn = None;
                    tensor_abort("TransportUnavailable")
                }
            }
        };
        let _ =
            tokio::time::timeout(io_timeout, write_srxt_uds_frame_async(&mut stream, &resp)).await;
    }

    let _ = fs::remove_file(&sock_path);
    Ok(())
}

/// `iroh::protocol::ProtocolHandler` serving `sharbh/tensor/1` strictly to paired peers.
#[derive(Debug, Clone)]
pub struct TensorProtocolHandler {
    allowed_peers: Arc<Mutex<BTreeSet<[u8; 32]>>>,
    handler: Arc<dyn TensorFrameHandler>,
}

impl TensorProtocolHandler {
    /// Creates a handler with an explicit paired-peer Ed25519 allowlist (fail-closed, zero TOFU).
    pub fn new(allowed_peers: BTreeSet<[u8; 32]>, handler: Arc<dyn TensorFrameHandler>) -> Self {
        Self {
            allowed_peers: Arc::new(Mutex::new(allowed_peers)),
            handler,
        }
    }

    /// Adds a paired `PersonalFleet` peer Ed25519 public key to the allowlist.
    pub fn allow_peer(&self, peer_id: [u8; 32]) {
        if peer_id == [0u8; 32] {
            return;
        }
        if let Ok(mut guard) = self.allowed_peers.lock()
            && (guard.len() < MAX_ALLOWED_MESH_PEERS || guard.contains(&peer_id))
        {
            guard.insert(peer_id);
        }
    }

    fn is_peer_allowed(&self, peer_id: &[u8; 32]) -> bool {
        self.allowed_peers
            .lock()
            .map(|guard| guard.contains(peer_id))
            .unwrap_or(false)
    }
}

const MAX_CONCURRENT_TENSOR_STREAMS_PER_CONN: usize = 64;
const TENSOR_STREAM_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl ProtocolHandler for TensorProtocolHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote_id = *connection.remote_id().as_bytes();
        if !self.is_peer_allowed(&remote_id) {
            connection.close(1u32.into(), b"unpaired_tensor_peer");
            return Ok(());
        }
        let permits = Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_TENSOR_STREAMS_PER_CONN,
        ));
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let Ok(permit) = permits.clone().acquire_owned().await else {
                let _ = send.finish();
                break;
            };
            let handler = self.handler.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let frame = match tokio::time::timeout(
                    TENSOR_STREAM_IO_TIMEOUT,
                    read_tensor_frame(&mut recv),
                )
                .await
                {
                    Ok(Ok(f)) => f,
                    Ok(Err(_)) | Err(_) => {
                        let _ = send.finish();
                        return;
                    }
                };
                let resp = handler.handle_frame(remote_id, frame);
                let _ = tokio::time::timeout(
                    TENSOR_STREAM_IO_TIMEOUT,
                    write_tensor_frame(&mut send, &resp),
                )
                .await;
                let _ = send.finish();
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_tensor_handler_validates_stage_init_strictly() -> Result<(), String> {
        let handler = DefaultTensorFrameHandler;
        let peer = [0u8; 32];

        // Oversize StageInit rejected.
        let big = handler.handle_frame(
            peer,
            TensorFrame {
                kind: TensorFrameKind::StageInit,
                flags: 0,
                payload: vec![b' '; MAX_TENSOR_STAGE_INIT_BYTES + 1],
            },
        );
        assert_eq!(big.kind, TensorFrameKind::Abort);

        // Invalid owns_embedding / owns_lm_head rejected.
        let bad_plan = PipelineStagePlan {
            stage_index: 0,
            stage_count: 2,
            start_layer: 0,
            end_layer: 8,
            owns_embedding: false,
            owns_lm_head: true,
        };
        let bad_resp = handler.handle_frame(
            peer,
            TensorFrame {
                kind: TensorFrameKind::StageInit,
                flags: 0,
                payload: serde_json::to_vec(&bad_plan).map_err(|e| e.to_string())?,
            },
        );
        assert_eq!(bad_resp.kind, TensorFrameKind::Abort);

        // Valid plan accepted and canonically re-serialized (whitespace stripped).
        let good_raw = br#" { "stage_index": 0, "stage_count": 2, "start_layer": 0, "end_layer": 8, "owns_embedding": true, "owns_lm_head": false } "#;
        let good_resp = handler.handle_frame(
            peer,
            TensorFrame {
                kind: TensorFrameKind::StageInit,
                flags: 0,
                payload: good_raw.to_vec(),
            },
        );
        assert_eq!(good_resp.kind, TensorFrameKind::StageInit);
        assert_eq!(good_resp.flags, 1);
        assert!(!good_resp.payload.starts_with(b" "));
        Ok(())
    }

    #[test]
    fn relay_usage_ledger_enforces_bounds_mode_and_symlink_guards()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srx-relay-ledger-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;

        let ledger = RelayUsageLedger::new(&base);
        let rec = ledger.check_and_record(1024, "2026-12-24", false)?;
        assert_eq!(rec.bytes, 1024);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(ledger.path())?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let temps: Vec<_> = fs::read_dir(&base)?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(temps.is_empty(), "leftover tmp files: {temps:?}");

        // Oversize file rejected.
        fs::write(
            ledger.path(),
            vec![b' '; (MAX_RELAY_USAGE_FILE_BYTES as usize) + 1],
        )?;
        assert!(ledger.load("2026-12-24").is_err());

        #[cfg(unix)]
        {
            let target = base.join("outside.json");
            fs::write(&target, r#"{"utc_day":"2026-12-24","bytes":1}"#)?;
            let link = base.join("link.json");
            std::os::unix::fs::symlink(&target, &link)?;
            let sym_ledger = RelayUsageLedger::with_caps(link, 4096, 8192);
            assert!(sym_ledger.load("2026-12-24").is_err());
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn parse_ed25519_hex_rejects_zero_and_weak_keys() {
        assert!(parse_ed25519_hex(&"00".repeat(32)).is_err());
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let mut weak_hex = String::with_capacity(64);
        for b in weak {
            weak_hex.push_str(&format!("{b:02x}"));
        }
        assert!(parse_ed25519_hex(&weak_hex).is_err());
        assert!(parse_ed25519_hex(&"ab".repeat(32)).is_ok());
    }

    #[test]
    fn lease_tracker_enforces_zero_id_cap_and_peer_isolation() {
        let tracker = MeshLeaseTracker::new();
        let peer_a = [0x11u8; 32];
        let peer_b = [0x22u8; 32];
        let lease = [0x33u8; 16];

        assert!(!tracker.try_register_for_peer(peer_a, [0u8; 16], 100));
        assert!(tracker.try_register_for_peer(peer_a, lease, 100));
        assert!(!tracker.try_register_for_peer(peer_b, lease, 101));
        assert!(!tracker.heartbeat_for_peer(peer_b, lease, 102));
        assert!(!tracker.cancel_for_peer(peer_b, lease));
        assert!(tracker.is_owned_by(peer_a, lease));
        assert!(tracker.heartbeat_for_peer(peer_a, lease, 103));
        assert!(tracker.cancel_for_peer(peer_a, lease));
        assert_eq!(tracker.active_count(), 0);

        for i in 1..=(MAX_ACTIVE_MESH_LEASES as u128) {
            tracker.register(i.to_le_bytes(), 1_000);
        }
        assert_eq!(tracker.active_count(), MAX_ACTIVE_MESH_LEASES);
        assert!(!tracker.try_register_for_peer(peer_a, u128::MAX.to_le_bytes(), 1_000));
    }

    #[test]
    fn default_mesh_handler_rejects_local_origin_zero_ids_and_bad_ttl() -> Result<(), String> {
        let handler = DefaultMeshFrameHandler;
        let leases = MeshLeaseTracker::new();
        let peer = [0x44u8; 32];

        let cases = [
            TryReserveReq {
                lease_id: [0x55u8; 16],
                peer_device_id: [0x66u8; 16],
                origin: srx_proto::LeaseOrigin::Local,
                cpu_rss_bytes: 1024,
                gpu_vram_bytes: 0,
                ttl_ms: 10_000,
                model_id: None,
            },
            TryReserveReq {
                lease_id: [0u8; 16],
                peer_device_id: [0x66u8; 16],
                origin: srx_proto::LeaseOrigin::PersonalMesh,
                cpu_rss_bytes: 1024,
                gpu_vram_bytes: 0,
                ttl_ms: 10_000,
                model_id: None,
            },
            TryReserveReq {
                lease_id: [0x55u8; 16],
                peer_device_id: [0u8; 16],
                origin: srx_proto::LeaseOrigin::PersonalMesh,
                cpu_rss_bytes: 1024,
                gpu_vram_bytes: 0,
                ttl_ms: 10_000,
                model_id: None,
            },
            TryReserveReq {
                lease_id: [0x55u8; 16],
                peer_device_id: [0x66u8; 16],
                origin: srx_proto::LeaseOrigin::PersonalMesh,
                cpu_rss_bytes: 1024,
                gpu_vram_bytes: 0,
                ttl_ms: 0,
                model_id: None,
            },
            TryReserveReq {
                lease_id: [0x55u8; 16],
                peer_device_id: [0x66u8; 16],
                origin: srx_proto::LeaseOrigin::PersonalMesh,
                cpu_rss_bytes: 1024,
                gpu_vram_bytes: 0,
                ttl_ms: MAX_MESH_LEASE_TTL_MS + 1,
                model_id: None,
            },
        ];

        for req in cases {
            let payload = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
            let resp_frame = handler.handle_frame(
                peer,
                MeshFrame {
                    kind: MeshFrameKind::TryReserve,
                    flags: 0,
                    payload,
                },
                &leases,
            );
            let resp: TryReserveResp =
                serde_json::from_slice(&resp_frame.payload).map_err(|e| e.to_string())?;
            assert!(!resp.granted);
            assert_eq!(resp.hold_reason, Some(HoldReason::PolicyDenied));
        }
        assert_eq!(leases.active_count(), 0);
        Ok(())
    }

    #[test]
    fn spec_draft_verify_request_and_reply_validators_enforce_bounds() -> Result<(), String> {
        let valid_batch = serde_json::to_vec(&SpecDraftBatchReq {
            session_id: [1u8; 16],
            round_seq: 1,
            tokenizer_sha256: [2u8; 32],
            prefix_len: 4,
            draft_tokens: vec![10, 11],
            draft_probs_bps: vec![9_500, MAX_SPEC_BPS],
        })
        .map_err(|e| e.to_string())?;
        assert!(validate_spec_draft_verify_request(SPEC_FLAG_VERIFY_BATCH, &valid_batch).is_ok());
        assert!(validate_spec_draft_verify_request(99, &valid_batch).is_err());

        let too_many_draft = serde_json::to_vec(&SpecDraftBatchReq {
            session_id: [1u8; 16],
            round_seq: 1,
            tokenizer_sha256: [2u8; 32],
            prefix_len: 4,
            draft_tokens: vec![1; MAX_SPEC_DRAFT_TOKENS + 1],
            draft_probs_bps: vec![5_000; MAX_SPEC_DRAFT_TOKENS + 1],
        })
        .map_err(|e| e.to_string())?;
        assert!(
            validate_spec_draft_verify_request(SPEC_FLAG_VERIFY_GREEDY, &too_many_draft).is_err()
        );

        let bad_bps = serde_json::to_vec(&SpecDraftBatchReq {
            session_id: [1u8; 16],
            round_seq: 1,
            tokenizer_sha256: [2u8; 32],
            prefix_len: 4,
            draft_tokens: vec![10],
            draft_probs_bps: vec![MAX_SPEC_BPS + 1],
        })
        .map_err(|e| e.to_string())?;
        assert!(validate_spec_draft_verify_request(SPEC_FLAG_VERIFY_BATCH, &bad_bps).is_err());

        let frontier_too_big = serde_json::to_vec(&TokenFrontierSnapshot {
            session_id: [1u8; 16],
            tokenizer_sha256: [2u8; 32],
            prompt_tokens: vec![1; MAX_SPEC_FRONTIER_TOKENS],
            emitted_tokens: vec![2],
        })
        .map_err(|e| e.to_string())?;
        assert!(
            validate_spec_draft_verify_request(SPEC_FLAG_FRONTIER_SYNC, &frontier_too_big).is_err()
        );

        let ok_reply_payload = serde_json::to_vec(&SpecVerifyBatchResp {
            session_id: [1u8; 16],
            round_seq: 1,
            accepted_count: 2,
            bonus_token: Some(12),
            hold_reason: None,
        })
        .map_err(|e| e.to_string())?;
        assert!(
            validate_spec_verify_reply_frame(&MeshFrame {
                kind: MeshFrameKind::SpecDraftVerify,
                flags: SPEC_FLAG_OK,
                payload: ok_reply_payload.clone(),
            })
            .is_ok()
        );
        assert!(
            validate_spec_verify_reply_frame(&MeshFrame {
                kind: MeshFrameKind::SpecDraftVerify,
                flags: 0,
                payload: ok_reply_payload.clone(),
            })
            .is_ok()
        );
        assert!(
            validate_spec_verify_reply_frame(&MeshFrame {
                kind: MeshFrameKind::SpecDraftVerify,
                flags: 9,
                payload: ok_reply_payload.clone(),
            })
            .is_err()
        );
        assert!(
            validate_spec_verify_reply_frame(&MeshFrame {
                kind: MeshFrameKind::TryReserve,
                flags: SPEC_FLAG_OK,
                payload: ok_reply_payload,
            })
            .is_err()
        );
        assert!(
            validate_spec_verify_reply_frame(&MeshFrame {
                kind: MeshFrameKind::SpecDraftVerify,
                flags: SPEC_FLAG_OK,
                payload: b"{bad".to_vec(),
            })
            .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn daemon_bridge_charges_spec_draft_verify_request_once_and_reply_once()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::net::UnixListener;

        let base = std::env::temp_dir().join(format!("srx-sl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;
        let spec_sock = base.join("v.sock");
        let ledger_path = base.join("mesh-relay-usage.json");

        let reply_payload = serde_json::to_vec(&SpecVerifyBatchResp {
            session_id: [1u8; 16],
            round_seq: 1,
            accepted_count: 2,
            bonus_token: Some(7),
            hold_reason: None,
        })?;
        let reply_len = reply_payload.len() as u64;
        let reply_wire = encode_mesh_frame(&MeshFrame {
            kind: MeshFrameKind::SpecDraftVerify,
            flags: SPEC_FLAG_OK,
            payload: reply_payload,
        })?;

        // Stub verifier: read one request frame, write one fixed reply frame.
        let listener = UnixListener::bind(&spec_sock)?;
        let server = std::thread::spawn(move || -> Result<usize, String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut header = [0u8; MESH_HEADER_LEN];
            stream.read_exact(&mut header).map_err(|e| e.to_string())?;
            let len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload).map_err(|e| e.to_string())?;
            stream.write_all(&reply_wire).map_err(|e| e.to_string())?;
            stream.flush().map_err(|e| e.to_string())?;
            Ok(len)
        });

        let request_payload = serde_json::to_vec(&SpecDraftBatchReq {
            session_id: [1u8; 16],
            round_seq: 1,
            tokenizer_sha256: [2u8; 32],
            prefix_len: 4,
            draft_tokens: vec![10, 11],
            draft_probs_bps: vec![9_500, 8_000],
        })?;
        let request_len = request_payload.len() as u64;

        let ledger = RelayUsageLedger::with_caps(ledger_path.clone(), 1 << 20, 1 << 24);
        let handler =
            DaemonBridgeMeshFrameHandler::new(base.join("worker.sock"), Some(ledger), false)
                .with_spec_sock(Some(spec_sock));
        let leases = MeshLeaseTracker::new();
        let resp = handler.handle_frame(
            [0x44u8; 32],
            MeshFrame {
                kind: MeshFrameKind::SpecDraftVerify,
                flags: SPEC_FLAG_VERIFY_BATCH,
                payload: request_payload,
            },
            &leases,
        );
        assert_eq!(resp.kind, MeshFrameKind::SpecDraftVerify);
        assert_eq!(resp.flags, SPEC_FLAG_OK);
        assert_eq!(resp.payload.len() as u64, reply_len);

        let seen_len = server
            .join()
            .map_err(|_| "stub verifier thread panicked")??;
        assert_eq!(seen_len as u64, request_len);

        let record =
            RelayUsageLedger::with_caps(ledger_path, 1 << 20, 1 << 24).load(&current_utc_day())?;
        assert_eq!(
            record.bytes,
            request_len + reply_len,
            "ledger must book the request once and the reply once"
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
