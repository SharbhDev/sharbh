//! Bounded `4096`-item non-blocking ring, rotating local JSONL writer, and 1-minute rollups
//! (`specs/compute.md` §3.8, `CMP-19`, `FF-115`).

use crate::error::TelemetryError;
use crate::scrub::scrub_span_event;
use serde::{Deserialize, Serialize};
use srx_proto::{AdeSpanEvent, SpanBucket};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Hard non-blocking ring buffer capacity (`specs/compute.md` §3.8).
pub const RING_CAPACITY: usize = 4_096;

/// Default rotating JSONL file ceiling (`32 MiB`).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Default retained rotating JSONL file count (`8` files = `256 MiB` hard cap).
pub const DEFAULT_MAX_FILES: usize = 8;

/// Maximum length allowed for a rotating sink `date_tag`.
pub const MAX_DATE_TAG_BYTES: usize = 32;

/// Maximum number of distinct 1-minute rollup buckets retained in memory.
pub const MAX_ROLLUP_BUCKETS: usize = 4_096;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

#[cfg(target_os = "macos")]
fn is_system_root_symlink(path: &Path) -> bool {
    matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
}

#[cfg(not(target_os = "macos"))]
fn is_system_root_symlink(_path: &Path) -> bool {
    false
}

fn check_dir_ancestors_no_symlink(dir: &Path) -> Result<(), TelemetryError> {
    for anc in dir.ancestors() {
        if anc.as_os_str().is_empty() || is_system_root_symlink(anc) {
            continue;
        }
        match fs::symlink_metadata(anc) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(TelemetryError::InvalidPath(format!(
                    "telemetry directory ancestor is a symlink or non-directory: {}",
                    anc.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(TelemetryError::Storage(format!(
                    "stat telemetry directory {}: {e}",
                    anc.display()
                )));
            }
        }
    }
    Ok(())
}

/// Trait matching `specs/compute.md` §2.3 for rotating local JSONL / opt-in OTLP sinks.
pub trait TelemetrySink: Send + Sync {
    fn emit(&self, event: &AdeSpanEvent) -> Result<(), String>;
    fn dropped_spans_total(&self) -> u64;
}

/// Rotating JSONL sink configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatingSinkConfig {
    pub dir: PathBuf,
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub date_tag: String,
}

impl RotatingSinkConfig {
    pub fn new(dir: PathBuf, date_tag: impl Into<String>) -> Self {
        Self {
            dir,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_files: DEFAULT_MAX_FILES,
            date_tag: date_tag.into(),
        }
    }

    pub fn validate(&self) -> Result<(), TelemetryError> {
        const MAX_CONFIG_FILES: usize = 1_024;
        const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024 * 1024;
        if self.dir.as_os_str().is_empty()
            || self
                .dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || self
                .dir
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(TelemetryError::InvalidPath(
                "telemetry dir must be non-empty without parent traversal, control, or invisible chars"
                    .to_owned(),
            ));
        }
        if self.max_file_bytes == 0 || self.max_file_bytes > MAX_CONFIG_FILE_BYTES {
            return Err(TelemetryError::InvalidConfig(format!(
                "max_file_bytes must be between 1 and {MAX_CONFIG_FILE_BYTES}"
            )));
        }
        if self.max_files == 0 || self.max_files > MAX_CONFIG_FILES {
            return Err(TelemetryError::InvalidConfig(format!(
                "max_files must be between 1 and {MAX_CONFIG_FILES}"
            )));
        }
        if self.date_tag.is_empty()
            || self.date_tag.len() > MAX_DATE_TAG_BYTES
            || !self
                .date_tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(TelemetryError::InvalidConfig(
                "date_tag must be 1..=32 ASCII [a-zA-Z0-9-] bytes".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Aggregated 1-minute micro-rollup across a single [`SpanBucket`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinuteRollup {
    pub minute_unix_s: i64,
    pub bucket: String,
    pub span_count: u64,
    pub error_count: u64,
    pub total_duration_ms: u64,
}

/// Compact summary surfaced by `srx diag top`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagTopReport {
    pub buffered_spans: usize,
    pub emitted_spans_total: u64,
    pub dropped_spans_total: u64,
    pub redactions_total: u64,
    pub rollups: Vec<MinuteRollup>,
}

fn bucket_label(bucket: SpanBucket) -> &'static str {
    match bucket {
        SpanBucket::Llm => "llm",
        SpanBucket::RemoteCompute => "remote_compute",
        SpanBucket::Queue => "queue",
        SpanBucket::HumanWait => "human_wait",
        SpanBucket::LocalTool => "local_tool",
        SpanBucket::OfflineTransferIo => "offline_transfer_io",
        SpanBucket::ProximityRadio => "proximity_radio",
        SpanBucket::MeshOffload => "mesh_offload",
        SpanBucket::IdentitySync => "identity_sync",
    }
}

struct RingState {
    queue: VecDeque<AdeSpanEvent>,
    rollups: BTreeMap<(i64, &'static str), MinuteRollup>,
    active_seq: u32,
    active_bytes: u64,
}

/// Non-blocking local-first telemetry ring and rotating JSONL sink.
pub struct LocalTelemetryStore {
    capacity: usize,
    state: Mutex<RingState>,
    emitted_total: AtomicU64,
    dropped_total: AtomicU64,
    redactions_total: AtomicU64,
}

impl Default for LocalTelemetryStore {
    fn default() -> Self {
        Self::new(RING_CAPACITY)
    }
}

impl LocalTelemetryStore {
    /// Creates a bounded ring capped at `capacity` (`1..=RING_CAPACITY`).
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, RING_CAPACITY);
        Self {
            capacity: cap,
            state: Mutex::new(RingState {
                queue: VecDeque::with_capacity(cap.min(256)),
                rollups: BTreeMap::new(),
                active_seq: 1,
                active_bytes: 0,
            }),
            emitted_total: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
            redactions_total: AtomicU64::new(0),
        }
    }

    /// Returns total spans dropped due to ring saturation (`CMP-19`).
    pub fn dropped_spans_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Acquire)
    }

    /// Returns total spans accepted into the ring.
    pub fn emitted_spans_total(&self) -> u64 {
        self.emitted_total.load(Ordering::Acquire)
    }

    /// Returns total secret/PII/spoof redactions applied.
    pub fn redactions_total(&self) -> u64 {
        self.redactions_total.load(Ordering::Acquire)
    }

    /// Returns a compact `srx diag top` diagnostic snapshot.
    pub fn diag_top(&self) -> DiagTopReport {
        let (buffered_spans, rollups) = match self.state.lock() {
            Ok(guard) => (guard.queue.len(), guard.rollups.values().cloned().collect()),
            Err(_) => (0, Vec::new()),
        };
        DiagTopReport {
            buffered_spans,
            emitted_spans_total: self.emitted_spans_total(),
            dropped_spans_total: self.dropped_spans_total(),
            redactions_total: self.redactions_total(),
            rollups,
        }
    }

    /// Flushes currently buffered spans into rotating JSONL files under `config.dir`.
    /// Rejects symlinks and enforces `max_file_bytes` and `max_files` retention caps.
    pub fn flush_to_jsonl(&self, config: &RotatingSinkConfig) -> Result<usize, TelemetryError> {
        config.validate()?;
        check_dir_ancestors_no_symlink(&config.dir)?;
        fs::create_dir_all(&config.dir)
            .map_err(|e| TelemetryError::Storage(format!("create telemetry dir failed: {e}")))?;
        let dir_meta = fs::symlink_metadata(&config.dir)
            .map_err(|e| TelemetryError::Storage(format!("stat telemetry dir failed: {e}")))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(TelemetryError::InvalidPath(
                "telemetry directory must not be a symlink".to_owned(),
            ));
        }

        let (batch, mut active_seq, mut active_bytes) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| TelemetryError::Storage("telemetry ring lock poisoned".to_owned()))?;
            let drained: Vec<AdeSpanEvent> = guard.queue.drain(..).collect();
            (drained, guard.active_seq, guard.active_bytes)
        };

        let mut written = 0usize;
        let max_roll_attempts = config.max_files.saturating_add(64);
        let flush_res: Result<(), TelemetryError> = (|| {
            // A store that has not written yet continues after the highest file on disk.
            if active_seq == 1 && active_bytes == 0 && !batch.is_empty() {
                active_seq = active_seq.max(highest_jsonl_seq(&config.dir, &config.date_tag)?);
            }
            for event in &batch {
                let mut line = serde_json::to_vec(event).map_err(|e| {
                    TelemetryError::Serialization(format!("encode span JSONL: {e}"))
                })?;
                line.push(b'\n');

                let mut attempts = 0usize;
                let (mut file, file_path) = loop {
                    if active_bytes > 0
                        && active_bytes.saturating_add(line.len() as u64) > config.max_file_bytes
                    {
                        active_seq = active_seq.saturating_add(1);
                        active_bytes = 0;
                    }

                    let file_path = config
                        .dir
                        .join(format!("spans-{}-{active_seq:04}.jsonl", config.date_tag));
                    let pre_meta = match fs::symlink_metadata(&file_path) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                                return Err(TelemetryError::InvalidPath(format!(
                                    "refusing symlink or non-regular telemetry file: {}",
                                    file_path.display()
                                )));
                            }
                            Some(meta)
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e) => {
                            return Err(TelemetryError::Storage(format!(
                                "stat telemetry JSONL failed: {e}"
                            )));
                        }
                    };
                    let mut opts = OpenOptions::new();
                    opts.create(true).append(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600)
                            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
                    }
                    let file = opts.open(&file_path).map_err(|e| {
                        TelemetryError::Storage(format!("open telemetry JSONL failed: {e}"))
                    })?;
                    let file_meta = file.metadata().map_err(|e| {
                        TelemetryError::Storage(format!("stat opened telemetry JSONL failed: {e}"))
                    })?;
                    if !file_meta.file_type().is_file() {
                        return Err(TelemetryError::InvalidPath(format!(
                            "refusing non-regular telemetry file: {}",
                            file_path.display()
                        )));
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        if let Some(ref pre) = pre_meta
                            && (file_meta.dev() != pre.dev() || file_meta.ino() != pre.ino())
                        {
                            return Err(TelemetryError::InvalidPath(format!(
                                "telemetry file changed during open: {}",
                                file_path.display()
                            )));
                        }
                        if file_meta.nlink() != 1 {
                            return Err(TelemetryError::InvalidPath(format!(
                                "refusing hardlinked telemetry file: {}",
                                file_path.display()
                            )));
                        }
                        if (file_meta.permissions().mode() & 0o077) != 0 {
                            file.set_permissions(fs::Permissions::from_mode(0o600))
                                .map_err(|e| {
                                    TelemetryError::Storage(format!(
                                        "tighten telemetry JSONL mode failed: {e}"
                                    ))
                                })?;
                        }
                    }
                    #[cfg(not(unix))]
                    let _ = &pre_meta;
                    if active_bytes == 0 && file_meta.len() > 0 {
                        active_bytes = file_meta.len();
                        if active_bytes.saturating_add(line.len() as u64) > config.max_file_bytes
                            && attempts < max_roll_attempts
                        {
                            attempts += 1;
                            active_seq = active_seq.saturating_add(1);
                            active_bytes = 0;
                            continue;
                        }
                    }
                    break (file, file_path);
                };
                let _ = &file_path;
                file.write_all(&line).map_err(|e| {
                    TelemetryError::Storage(format!("write telemetry JSONL failed: {e}"))
                })?;
                active_bytes = active_bytes.saturating_add(line.len() as u64);
                written += 1;
            }
            Ok(())
        })();

        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| TelemetryError::Storage("telemetry ring lock poisoned".to_owned()))?;
            guard.active_seq = active_seq;
            guard.active_bytes = active_bytes;
            if flush_res.is_err() && written < batch.len() {
                let mut requeued = VecDeque::with_capacity(
                    (batch.len() - written + guard.queue.len()).min(self.capacity),
                );
                for ev in &batch[written..] {
                    if requeued.len() >= self.capacity {
                        break;
                    }
                    requeued.push_back(ev.clone());
                }
                for ev in guard.queue.drain(..) {
                    if requeued.len() >= self.capacity {
                        break;
                    }
                    requeued.push_back(ev);
                }
                guard.queue = requeued;
            }
        }
        flush_res?;

        prune_old_jsonl_files(&config.dir, config.max_files)?;
        Ok(written)
    }
}

const MAX_PRUNE_DIR_ENTRIES: usize = 16_384;

fn jsonl_sort_key(path: &Path) -> (String, u64, String) {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if let Some(stem) = name
        .strip_prefix("spans-")
        .and_then(|s| s.strip_suffix(".jsonl"))
        && let Some((tag, seq_str)) = stem.rsplit_once('-')
        && let Ok(seq) = seq_str.parse::<u64>()
    {
        return (tag.to_owned(), seq, name);
    }
    (String::new(), u64::MAX, name)
}

/// Highest on-disk sequence a restarted store resumes from. The gap up to `u32::MAX` keeps
/// `2^31` rollovers before `saturating_add` pins the counter on one file.
const MAX_RESUME_SEQ: u32 = u32::MAX / 2;

fn highest_jsonl_seq(dir: &Path, date_tag: &str) -> Result<u32, TelemetryError> {
    let mut highest = 0u32;
    for (scanned, entry_res) in fs::read_dir(dir)
        .map_err(|e| TelemetryError::Storage(format!("read telemetry dir failed: {e}")))?
        .enumerate()
    {
        if scanned >= MAX_PRUNE_DIR_ENTRIES {
            break;
        }
        let entry = entry_res
            .map_err(|e| TelemetryError::Storage(format!("read telemetry entry failed: {e}")))?;
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let (tag, seq, _) = jsonl_sort_key(&entry.path());
        if tag == date_tag
            && let Ok(seq) = u32::try_from(seq)
            && seq <= MAX_RESUME_SEQ
        {
            highest = highest.max(seq);
        }
    }
    Ok(highest)
}

fn prune_old_jsonl_files(dir: &Path, max_files: usize) -> Result<(), TelemetryError> {
    let mut files: Vec<PathBuf> = Vec::new();
    for (scanned, entry_res) in fs::read_dir(dir)
        .map_err(|e| TelemetryError::Storage(format!("read telemetry dir failed: {e}")))?
        .enumerate()
    {
        if scanned >= MAX_PRUNE_DIR_ENTRIES {
            break;
        }
        let entry = entry_res
            .map_err(|e| TelemetryError::Storage(format!("read telemetry entry failed: {e}")))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("spans-") && name_str.ends_with(".jsonl") {
            files.push(entry.path());
        }
    }
    files.sort_by_key(|p| jsonl_sort_key(p));
    while files.len() > max_files {
        let oldest = files.remove(0);
        if let Ok(meta) = fs::symlink_metadata(&oldest)
            && !meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(&oldest);
        }
    }
    Ok(())
}

impl TelemetrySink for LocalTelemetryStore {
    fn emit(&self, event: &AdeSpanEvent) -> Result<(), String> {
        let (clean, hits) = scrub_span_event(event, false, false);
        if hits > 0 {
            self.redactions_total
                .fetch_add(hits as u64, Ordering::Relaxed);
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| "telemetry ring lock poisoned".to_owned())?;
        if guard.queue.len() >= self.capacity {
            self.dropped_total.fetch_add(1, Ordering::Release);
            return Ok(());
        }

        let minute_unix_s = clean.start_unix_ns.div_euclid(60_000_000_000) * 60;
        let bucket_str = bucket_label(clean.bucket);
        let dur_ms =
            (clean.end_unix_ns.saturating_sub(clean.start_unix_ns)).max(0) as u64 / 1_000_000;
        let key = (minute_unix_s, bucket_str);
        if !guard.rollups.contains_key(&key) && guard.rollups.len() >= MAX_ROLLUP_BUCKETS {
            let _ = guard.rollups.pop_first();
        }
        let entry = guard.rollups.entry(key).or_insert_with(|| MinuteRollup {
            minute_unix_s,
            bucket: bucket_str.to_owned(),
            span_count: 0,
            error_count: 0,
            total_duration_ms: 0,
        });
        entry.span_count = entry.span_count.saturating_add(1);
        if !clean.status_ok {
            entry.error_count = entry.error_count.saturating_add(1);
        }
        entry.total_duration_ms = entry.total_duration_ms.saturating_add(dur_ms);

        guard.queue.push_back(clean);
        self.emitted_total.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn dropped_spans_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Acquire)
    }
}
