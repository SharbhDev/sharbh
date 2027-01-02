//! Frozen 8-symbol pure `extern "C"` C-ABI for `libsrx_mobile.{a,so}` (`VER-SURF-45, 46`).

use crate::{
    ApprovalVerifier, LifecyclePhase, MobileError, MobileEvent, MobileRequest, MobileResponse,
    OfflineDraftQueue, ProtoVersion, SRX_MOBILE_ABI_VERSION,
};
use sha2::Digest;
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use std::collections::{BTreeMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroize;

pub const SRX_MOBILE_OK: i32 = 0;
pub const SRX_MOBILE_ERR_INVALID_HANDLE: i32 = -1;
pub const SRX_MOBILE_ERR_INVALID_ARG: i32 = -2;
pub const SRX_MOBILE_ERR_DECODE: i32 = -3;
pub const SRX_MOBILE_ERR_INTERNAL: i32 = -4;
pub const SRX_MOBILE_ERR_PANIC: i32 = -5;
/// Maximum byte size of an inbound `postcard` C-ABI frame (`1 MiB`).
pub const MAX_FFI_FRAME_BYTES: usize = 1_048_576;
/// Maximum concurrent live C-ABI sessions.
pub const MAX_MOBILE_SESSIONS: usize = 256;
const MAX_PENDING_EVENTS: usize = 1_024;
const MAX_COALESCED_DELTA_EVENTS: usize = 64;
const MAX_LAST_ERROR_BYTES: usize = 512;

fn sanitize_last_error(raw: String) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !crate::security::is_bidi_or_invisible_control(*c))
        .collect();
    let redacted = LinearSecretMatcher::new().redact(&cleaned).0;
    if redacted.len() <= MAX_LAST_ERROR_BYTES {
        redacted
    } else {
        let mut end = MAX_LAST_ERROR_BYTES;
        while end > 0 && !redacted.is_char_boundary(end) {
            end -= 1;
        }
        redacted[..end].to_owned()
    }
}

fn decode_hex_16(raw: &str) -> Option<[u8; 16]> {
    if raw.len() != 32 || !raw.is_ascii() {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 16];
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[idx] = u8::try_from((hi << 4) | lo).ok()?;
    }
    Some(out)
}

fn derive_sse_session_id(data: &str, fallback_zero: bool) -> [u8; 16] {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(data)
        && let Some(sid_str) = val
            .as_object()
            .and_then(|obj| obj.get("session_id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    {
        if let Some(decoded) = decode_hex_16(sid_str) {
            return decoded;
        }
        let digest = sha2::Sha256::digest(sid_str.as_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        return out;
    }
    if fallback_zero {
        return [0u8; 16];
    }
    let digest = sha2::Sha256::digest(data.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn is_control_event(ev: &MobileEvent) -> bool {
    match ev {
        MobileEvent::LifecycleChanged { .. }
        | MobileEvent::ApprovalReady { .. }
        | MobileEvent::NetworkResetRequired
        | MobileEvent::SuspendedCleanly
        | MobileEvent::RoamInboxRequestReady { .. } => true,
        MobileEvent::QuotaRevisionChanged { alert_active, .. } => *alert_active,
        MobileEvent::EditorViewportUpdated { .. }
        | MobileEvent::SessionDeltaBatch { .. }
        | MobileEvent::TerminalGridPatch { .. }
        | MobileEvent::OutlinerUpdated { .. }
        | MobileEvent::BgTasksUpdated { .. }
        | MobileEvent::WorkerHealthChanged { .. }
        | MobileEvent::SrsDueUpdated { .. }
        | MobileEvent::RoamUpdated { .. }
        | MobileEvent::HostDiscoveryEpochChanged { .. } => false,
    }
}

const MAX_SYNC_LOG_ENTRIES: usize = 512;
const MAX_QUOTA_SYNC_ROWS: usize = 64;
const MAX_QUOTA_SUMMARY_ACCOUNTS: u32 = 1_024;
const MAX_APPROVAL_FIELD_BYTES: usize = 128;

fn validate_approval_field(name: &str, raw: &str) -> Result<(), MobileError> {
    if raw.is_empty()
        || raw.len() > MAX_APPROVAL_FIELD_BYTES
        || raw.contains('|')
        || raw.chars().any(|c| {
            c.is_control() || c.is_whitespace() || crate::security::is_bidi_or_invisible_control(c)
        })
    {
        return Err(MobileError::Codec(format!(
            "invalid {name} in canonical approval payload"
        )));
    }
    Ok(())
}

fn sanitize_mobile_label(matcher: &LinearSecretMatcher, raw: &str, max_bytes: usize) -> String {
    let scan_cap = max_bytes.saturating_mul(4).max(256);
    let bounded = if raw.len() > scan_cap {
        let mut end = scan_cap;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        &raw[..end]
    } else {
        raw
    };
    let cleaned: String = bounded
        .chars()
        .filter(|c| !c.is_control() && !crate::security::is_bidi_or_invisible_control(*c))
        .collect();
    let redacted = matcher.redact(&cleaned).0;
    if redacted.len() <= max_bytes {
        redacted
    } else {
        let mut end = max_bytes;
        while end > 0 && !redacted.is_char_boundary(end) {
            end -= 1;
        }
        redacted[..end].to_owned()
    }
}

fn sanitize_quota_pool_snapshot(
    matcher: &LinearSecretMatcher,
    mut snap: crate::MobileQuotaPoolSnapshot,
) -> crate::MobileQuotaPoolSnapshot {
    snap.draining_accounts = snap.draining_accounts.min(MAX_QUOTA_SUMMARY_ACCOUNTS);
    snap.quarantined_accounts = snap.quarantined_accounts.min(MAX_QUOTA_SUMMARY_ACCOUNTS);
    snap.active_provider = snap
        .active_provider
        .take()
        .map(|s| sanitize_mobile_label(matcher, &s, 64));
    snap.active_account_fp = snap
        .active_account_fp
        .take()
        .map(|s| sanitize_mobile_label(matcher, &s, 32));
    snap.windows.truncate(MAX_QUOTA_SYNC_ROWS);
    for w in &mut snap.windows {
        w.account_fp = sanitize_mobile_label(matcher, &w.account_fp, 32);
        w.provider = sanitize_mobile_label(matcher, &w.provider, 64);
        w.handle_label = sanitize_mobile_label(matcher, &w.handle_label, 64);
        w.window_kind = sanitize_mobile_label(matcher, &w.window_kind, 32);
        w.billing_class = sanitize_mobile_label(matcher, &w.billing_class, 32);
        w.trust_ring = sanitize_mobile_label(matcher, &w.trust_ring, 32);
        w.source = sanitize_mobile_label(matcher, &w.source, 32);
        w.updated_ns = w.updated_ns.max(0);
        w.reset_at_ns = w.reset_at_ns.map(|ts| ts.max(0));
        if let (Some(lim), Some(rem)) = (w.limit_requests, w.remaining_requests) {
            w.remaining_requests = Some(rem.min(lim));
        }
        if let (Some(lim), Some(rem)) = (w.limit_tokens, w.remaining_tokens) {
            w.remaining_tokens = Some(rem.min(lim));
        }
    }
    snap.accounts.truncate(MAX_QUOTA_SYNC_ROWS);
    for a in &mut snap.accounts {
        a.account_fp = sanitize_mobile_label(matcher, &a.account_fp, 32);
        a.provider = sanitize_mobile_label(matcher, &a.provider, 64);
        a.handle_label = sanitize_mobile_label(matcher, &a.handle_label, 64);
        a.trust_ring = sanitize_mobile_label(matcher, &a.trust_ring, 32);
        a.status = sanitize_mobile_label(matcher, &a.status, 32);
    }
    snap
}

fn sanitize_host_discovery_snapshot(
    matcher: &LinearSecretMatcher,
    mut snap: crate::MobileHostDiscoverySnapshot,
) -> crate::MobileHostDiscoverySnapshot {
    snap.probe_stage = sanitize_mobile_label(matcher, &snap.probe_stage, 32);
    snap.path_entry_count = snap.path_entry_count.min(128);
    snap.ssh_key_count = snap.ssh_key_count.min(64);
    snap.proxy_hint_count = snap.proxy_hint_count.min(16);
    snap.accounts.truncate(MAX_QUOTA_SYNC_ROWS);
    for a in &mut snap.accounts {
        a.account_fp = sanitize_mobile_label(matcher, &a.account_fp, 64);
        a.provider = sanitize_mobile_label(matcher, &a.provider, 64);
        a.handle_label = sanitize_mobile_label(matcher, &a.handle_label, 64);
        a.observed = sanitize_mobile_label(matcher, &a.observed, 32);
        a.verdict = sanitize_mobile_label(matcher, &a.verdict, 32);
        a.usage_source = sanitize_mobile_label(matcher, &a.usage_source, 32);
    }
    snap
}

struct MobileSession {
    drafts: OfflineDraftQueue,
    terminal: crate::PredictiveTerminalState,
    push_decryptor: crate::PushBoxDecryptor,
    marketplace: crate::MobileMarketplaceCatalog,
    editor_frames: crate::frames::MobileEditorFrameState,
    outliner: crate::outliner::MobileOutlinerStore,
    plugins: crate::MobilePluginState,
    posture: crate::MobilePostureState,
    surface: crate::SurfaceKind,
    appearance: crate::MobileAppearanceState,
    quota_pool: crate::MobileQuotaPoolSnapshot,
    last_notified_quota_rev: u64,
    host_discovery: crate::MobileHostDiscoverySnapshot,
    bg_tasks: crate::MobileBgTasksSummary,
    media_meta: Option<crate::MobileMediaMeta>,
    worker_health: crate::MobileWorkerHealth,
    srs_summary: (u64, u32, u32),
    sync_log: VecDeque<crate::MobileSyncBatchItem>,
    next_sync_cursor: u64,
    sse_parser: crate::SseV2ChunkParser,
    secrets: LinearSecretMatcher,
    control_events: VecDeque<MobileEvent>,
    delta_events: VecDeque<MobileEvent>,
    last_error: Option<String>,
    lifecycle: LifecyclePhase,
}

impl Drop for MobileSession {
    fn drop(&mut self) {
        if let Some(ref mut err) = self.last_error {
            err.zeroize();
        }
    }
}

impl MobileSession {
    fn new() -> Self {
        Self {
            drafts: OfflineDraftQueue::new(),
            terminal: crate::PredictiveTerminalState::default(),
            push_decryptor: crate::PushBoxDecryptor::new(),
            marketplace: crate::MobileMarketplaceCatalog::default(),
            editor_frames: crate::frames::MobileEditorFrameState::new(),
            outliner: crate::outliner::MobileOutlinerStore::new(),
            plugins: crate::MobilePluginState::default(),
            posture: crate::MobilePostureState::default(),
            surface: crate::SurfaceKind::Mobile,
            appearance: crate::MobileAppearanceState::default(),
            quota_pool: crate::MobileQuotaPoolSnapshot::default(),
            last_notified_quota_rev: 0,
            host_discovery: crate::MobileHostDiscoverySnapshot::default(),
            bg_tasks: crate::MobileBgTasksSummary::default(),
            media_meta: None,
            worker_health: crate::MobileWorkerHealth {
                state: "Dormant".to_owned(),
                pid: None,
                crash_trips: 0,
                pss_kib: 0,
                available_in_build: false,
            },
            srs_summary: (0, 0, 0),
            sync_log: VecDeque::new(),
            next_sync_cursor: 1,
            sse_parser: crate::SseV2ChunkParser::default(),
            secrets: LinearSecretMatcher::new(),
            control_events: VecDeque::new(),
            delta_events: VecDeque::new(),
            last_error: None,
            lifecycle: LifecyclePhase::Foreground,
        }
    }

    fn push_event(&mut self, ev: MobileEvent) {
        if is_control_event(&ev) {
            if let MobileEvent::ApprovalReady { request_id } = ev
                && self.control_events.iter().any(|existing| {
                    matches!(existing, MobileEvent::ApprovalReady { request_id: r } if *r == request_id)
                })
            {
                return;
            }
            // Non-droppable lane vs deltas: deltas live in `delta_events` and never evict here.
            if self.control_events.len() >= MAX_PENDING_EVENTS {
                if let Some(pos) = self
                    .control_events
                    .iter()
                    .position(|existing| !matches!(existing, MobileEvent::ApprovalReady { .. }))
                {
                    let _ = self.control_events.remove(pos);
                } else {
                    let _ = self.control_events.pop_front();
                }
            }
            self.control_events.push_back(ev);
            return;
        }
        match ev {
            MobileEvent::SessionDeltaBatch { session_id, .. } => {
                if let Some(slot) = self.delta_events.iter_mut().find(|existing| {
                    matches!(existing, MobileEvent::SessionDeltaBatch { session_id: s, .. } if *s == session_id)
                }) {
                    *slot = ev;
                    return;
                }
                self.trim_coalesced_deltas();
                self.delta_events.push_back(ev);
            }
            MobileEvent::TerminalGridPatch { session_id, .. } => {
                if let Some(slot) = self.delta_events.iter_mut().find(|existing| {
                    matches!(existing, MobileEvent::TerminalGridPatch { session_id: s, .. } if *s == session_id)
                }) {
                    *slot = ev;
                    return;
                }
                self.trim_coalesced_deltas();
                self.delta_events.push_back(ev);
            }
            MobileEvent::BgTasksUpdated { .. } => {
                if let Some(slot) = self
                    .delta_events
                    .iter_mut()
                    .find(|existing| matches!(existing, MobileEvent::BgTasksUpdated { .. }))
                {
                    *slot = ev;
                    return;
                }
                if self.delta_events.len() >= MAX_PENDING_EVENTS {
                    let _ = self.delta_events.pop_front();
                }
                self.delta_events.push_back(ev);
            }
            MobileEvent::WorkerHealthChanged { .. } => {
                if let Some(slot) = self
                    .delta_events
                    .iter_mut()
                    .find(|existing| matches!(existing, MobileEvent::WorkerHealthChanged { .. }))
                {
                    *slot = ev;
                    return;
                }
                if self.delta_events.len() >= MAX_PENDING_EVENTS {
                    let _ = self.delta_events.pop_front();
                }
                self.delta_events.push_back(ev);
            }
            other => {
                if self.delta_events.len() >= MAX_PENDING_EVENTS {
                    let _ = self.delta_events.pop_front();
                }
                self.delta_events.push_back(other);
            }
        }
    }

    fn trim_coalesced_deltas(&mut self) {
        let count = self
            .delta_events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    MobileEvent::SessionDeltaBatch { .. } | MobileEvent::TerminalGridPatch { .. }
                )
            })
            .count();
        if count >= MAX_COALESCED_DELTA_EVENTS
            && let Some(pos) = self.delta_events.iter().position(|e| {
                matches!(
                    e,
                    MobileEvent::SessionDeltaBatch { .. } | MobileEvent::TerminalGridPatch { .. }
                )
            })
        {
            self.delta_events.remove(pos);
        }
    }

    fn pop_event(&mut self) -> Option<MobileEvent> {
        self.control_events
            .pop_front()
            .or_else(|| self.delta_events.pop_front())
    }

    fn set_last_error(&mut self, next: Option<String>) {
        if let Some(ref mut err) = self.last_error {
            err.zeroize();
        }
        self.last_error = next.map(sanitize_last_error);
    }
}

fn ingest_sse_chunk_into_session(
    session: &mut MobileSession,
    chunk: &[u8],
) -> Result<MobileResponse, MobileError> {
    match session.sse_parser.ingest(chunk) {
        Err(err) => Err(err),
        Ok(frames) => {
            let mut resync_required = false;
            for frame in frames {
                match frame.event.as_str() {
                    "resync_required" => {
                        resync_required = true;
                    }
                    "approval" => {
                        if session.surface == crate::SurfaceKind::TvKiosk {
                            continue;
                        }
                        let digest = sha2::Sha256::digest(frame.data.as_bytes());
                        let mut request_id = [0u8; 16];
                        request_id.copy_from_slice(&digest[..16]);
                        session.push_event(MobileEvent::ApprovalReady { request_id });
                    }
                    "chat.node" | "delta" | "session.delta" => {
                        let session_id = derive_sse_session_id(&frame.data, false);
                        let (redacted, _) = session.secrets.redact(&frame.data);
                        let seq = frame.id.unwrap_or_else(|| session.sse_parser.last_seq());
                        session.push_event(MobileEvent::SessionDeltaBatch {
                            session_id,
                            seq,
                            ops_json: redacted.into_bytes(),
                        });
                    }
                    "terminal.grid" => {
                        let session_id = derive_sse_session_id(&frame.data, true);
                        let row = crate::TerminalGridRow {
                            row: 0,
                            text: crate::strip_osc52_and_sanitize(
                                &frame.data,
                                &session.secrets,
                                crate::MAX_TERMINAL_GRID_ROW_BYTES,
                            ),
                        };
                        session.push_event(MobileEvent::TerminalGridPatch {
                            session_id,
                            rows: vec![row],
                        });
                    }
                    "quota" | "quota.updated" => {
                        let parsed = serde_json::from_str::<serde_json::Value>(&frame.data).ok();
                        let revision = parsed
                            .as_ref()
                            .and_then(|v| v.get("quota_revision"))
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or_else(|| {
                                frame.id.unwrap_or_else(|| session.sse_parser.last_seq())
                            });
                        let alert_active = parsed
                            .as_ref()
                            .and_then(|v| v.get("alert_active"))
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or_else(|| {
                                parsed.as_ref().is_some_and(|v| {
                                    v.get("quarantined_accounts")
                                        .and_then(serde_json::Value::as_u64)
                                        .is_some_and(|n| n > 0)
                                        || v.get("draining_accounts")
                                            .and_then(serde_json::Value::as_u64)
                                            .is_some_and(|n| n > 0)
                                })
                            });
                        if revision > session.quota_pool.quota_revision
                            && revision > session.last_notified_quota_rev
                        {
                            session.last_notified_quota_rev = revision;
                            session.push_event(MobileEvent::QuotaRevisionChanged {
                                revision,
                                alert_active,
                            });
                        }
                    }
                    _ => {}
                }
            }
            Ok(MobileResponse::SseChunkApplied {
                last_seq: session.sse_parser.last_seq(),
                resync_required,
            })
        }
    }
}

/// Pure-Rust dual-lane SSE v2 retention and `OSC 52` stripping probe (`VER-SURF-93`).
///
/// Returns `(approval_survived, max_delta_len, osc52_stripped)`.
pub fn verify_dual_lane_approval_retention(delta_burst: usize) -> (bool, usize, bool) {
    let mut session = MobileSession::new();
    let approval_chunk = b"id: 1\nevent: approval\ndata: {\"request_id\":\"req-w3\"}\n\n";
    let expected_digest = sha2::Sha256::digest(br#"{"request_id":"req-w3"}"#);
    let mut expected_id = [0u8; 16];
    expected_id.copy_from_slice(&expected_digest[..16]);
    if ingest_sse_chunk_into_session(&mut session, approval_chunk).is_err() {
        return (false, 0, false);
    }
    let osc_chunk = b"id: 2\nevent: terminal.grid\ndata: safe\x1b]52;c;c2VjcmV0\x07ok\n\n";
    if ingest_sse_chunk_into_session(&mut session, osc_chunk).is_err() {
        return (false, 0, false);
    }
    let mut max_delta_len = session.delta_events.len();
    for idx in 0..delta_burst {
        let seq = idx + 3;
        let sid_hi = idx % 256;
        let chunk = format!(
            "id: {seq}\nevent: session.delta\ndata: {{\"session_id\":\"{sid_hi:02x}02030405060708090a0b0c0d0e0f10\",\"msg\":\"d{idx}\"}}\n\n"
        );
        if ingest_sse_chunk_into_session(&mut session, chunk.as_bytes()).is_err() {
            return (false, max_delta_len, false);
        }
        max_delta_len = max_delta_len.max(session.delta_events.len());
    }
    let mut approval_survived = false;
    let mut osc52_stripped = true;
    while let Some(ev) = session.pop_event() {
        match ev {
            MobileEvent::ApprovalReady { request_id } if request_id == expected_id => {
                approval_survived = true;
            }
            MobileEvent::TerminalGridPatch { rows, .. } => {
                for row in rows {
                    if row.text.contains("\x1b]52;") || row.text.contains("c2VjcmV0") {
                        osc52_stripped = false;
                    }
                }
            }
            MobileEvent::SessionDeltaBatch { ops_json, .. }
                if ops_json.windows(5).any(|w| w == b"\x1b]52;") =>
            {
                osc52_stripped = false;
            }
            _ => {}
        }
    }
    (approval_survived, max_delta_len, osc52_stripped)
}

fn registry() -> &'static Mutex<BTreeMap<u64, MobileSession>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<u64, MobileSession>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn next_handle() -> u64 {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    loop {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        if id != 0 {
            return id;
        }
    }
}

/// Transfers ownership of `data` into caller-provided output pointers.
///
/// # Safety
/// Non-null `out_ptr` and `out_len` must be valid, writable, and aligned; callers
/// must release non-empty buffers with `srx_mobile_free_buf`.
#[allow(unsafe_code)]
unsafe fn write_out_buf(data: Vec<u8>, out_ptr: *mut *mut u8, out_len: *mut usize) {
    if out_ptr.is_null() || out_len.is_null() {
        return;
    }
    if data.is_empty() {
        // SAFETY: Caller passed valid non-null output pointers.
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        return;
    }
    let boxed = data.into_boxed_slice();
    let len = boxed.len();
    let raw = Box::into_raw(boxed) as *mut u8;
    // SAFETY: Caller passed valid non-null output pointers and frees them with srx_mobile_free_buf.
    unsafe {
        *out_ptr = raw;
        *out_len = len;
    }
}

/// Returns the frozen C-ABI version number (`1`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn srx_abi_version() -> u32 {
    SRX_MOBILE_ABI_VERSION
}

/// Creates a new mobile session and returns its opaque non-zero handle (`0` on error).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn srx_mobile_create() -> u64 {
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(mut map) = registry().lock() else {
            return 0;
        };
        if map.len() >= MAX_MOBILE_SESSIONS {
            return 0;
        }
        let handle = loop {
            let candidate = next_handle();
            if !map.contains_key(&candidate) {
                break candidate;
            }
        };
        map.insert(handle, MobileSession::new());
        handle
    }))
    .unwrap_or(0)
}

/// Destroys the mobile session for `handle`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn srx_mobile_destroy(handle: u64) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle == 0 {
            return SRX_MOBILE_ERR_INVALID_HANDLE;
        }
        let Ok(mut map) = registry().lock() else {
            return SRX_MOBILE_ERR_INTERNAL;
        };
        if map.remove(&handle).is_some() {
            SRX_MOBILE_OK
        } else {
            SRX_MOBILE_ERR_INVALID_HANDLE
        }
    }))
    .unwrap_or(SRX_MOBILE_ERR_PANIC)
}

/// Decodes a `postcard` [`MobileRequest`] frame and writes a `postcard` [`MobileResponse`].
///
/// # Safety
/// Keep `ptr` valid for `len` bytes when `len > 0`. Pass valid writable pointers or null for
/// `out_ptr` and `out_len` (`out_ptr` and `out_len` must be non-null to succeed).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_mobile_send_frame(
    handle: u64,
    ptr: *const u8,
    len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_ptr.is_null()
            || out_len.is_null()
            || ptr::eq(out_ptr.cast::<()>(), out_len.cast::<()>())
        {
            return SRX_MOBILE_ERR_INVALID_ARG;
        }
        // SAFETY: Checked non-null and non-aliasing output pointers above.
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        if handle == 0 {
            return SRX_MOBILE_ERR_INVALID_HANDLE;
        }
        if (len > 0 && ptr.is_null()) || len > MAX_FFI_FRAME_BYTES {
            return SRX_MOBILE_ERR_INVALID_ARG;
        }
        let bytes = if len == 0 {
            &[]
        } else {
            // SAFETY: Caller contract guarantees valid readable slice for `len` bytes.
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };

        let Ok(mut map) = registry().lock() else {
            return SRX_MOBILE_ERR_INTERNAL;
        };
        let Some(session) = map.get_mut(&handle) else {
            return SRX_MOBILE_ERR_INVALID_HANDLE;
        };

        let req: MobileRequest = match postcard::take_from_bytes(bytes) {
            Ok((r, [])) => r,
            Ok(_) => {
                session.set_last_error(Some("trailing bytes in frame".to_owned()));
                return SRX_MOBILE_ERR_DECODE;
            }
            Err(e) => {
                session.set_last_error(Some(format!("decode failed: {e}")));
                return SRX_MOBILE_ERR_DECODE;
            }
        };

        let resp_res = match req {
            MobileRequest::Ping => Ok(MobileResponse::Pong {
                abi_version: SRX_MOBILE_ABI_VERSION,
            }),
            MobileRequest::NegotiateVersion { peer_min, peer_max } => {
                ApprovalVerifier::negotiate_n4(ProtoVersion::CURRENT, peer_min, peer_max)
                    .map(|version| MobileResponse::VersionNegotiated { version })
            }
            MobileRequest::PresentApprovalCard { card } => {
                if session.surface == crate::SurfaceKind::TvKiosk {
                    Err(MobileError::TvRemoteConfirmRejected)
                } else if session.lifecycle == LifecyclePhase::SuspendNow {
                    Err(MobileError::Codec(
                        "cannot present approval card while suspended".to_owned(),
                    ))
                } else {
                    ApprovalVerifier::validate_card(&card).map(|()| {
                        session.push_event(MobileEvent::ApprovalReady {
                            request_id: card.request_id,
                        });
                        MobileResponse::ApprovalCardAccepted {
                            request_id: card.request_id,
                        }
                    })
                }
            }
            MobileRequest::QueueOfflineDraft {
                idempotency_key,
                body,
                requires_approval,
            } => {
                if session.surface == crate::SurfaceKind::TvKiosk {
                    Err(MobileError::TvRemoteConfirmRejected)
                } else if session.lifecycle == LifecyclePhase::SuspendNow {
                    Err(MobileError::Codec(
                        "cannot queue draft while suspended".to_owned(),
                    ))
                } else {
                    session
                        .drafts
                        .enqueue(idempotency_key, body, requires_approval)
                        .map(|count| MobileResponse::DraftQueued { count })
                }
            }
            MobileRequest::SurfaceInfo { surface } => {
                session.surface = surface;
                session.appearance.set_surface(surface);
                Ok(MobileResponse::SurfaceAck { surface })
            }
            MobileRequest::DecryptPushBox {
                sealed_box,
                recipient_secret_key,
                expected_sender_node_id,
                expected_device_id,
                now_ns,
            } => {
                let mut sk = recipient_secret_key;
                let res = (|| -> Result<MobileResponse, MobileError> {
                    if sealed_box.is_empty() || sealed_box.len() > crate::MAX_PUSH_BOX_BYTES {
                        return Err(MobileError::PushBoxTooLarge {
                            bytes: sealed_box.len(),
                        });
                    }
                    let push_box: crate::EncryptedPushBox = postcard::from_bytes(&sealed_box)
                        .map_err(|e| MobileError::Codec(e.to_string()))?;
                    let device_key = crate::StaticX25519Key::from_secret_bytes(sk);
                    let (kind, payload) = session.push_decryptor.decrypt_x25519(
                        &push_box,
                        &device_key,
                        &expected_sender_node_id,
                        expected_device_id,
                        now_ns,
                    )?;
                    let safe_preview = if kind == crate::PushEventKind::Plugin {
                        let card =
                            crate::PushBoxDecryptor::decode_plugin_approval_payload(&payload)?;
                        sanitize_last_error(format!(
                            "plugin:{} ({})",
                            card.plugin_id, card.license_spdx
                        ))
                    } else {
                        let raw_text = String::from_utf8_lossy(&payload);
                        sanitize_last_error(raw_text.into_owned())
                    };
                    Ok(MobileResponse::DecryptedPushSummary {
                        kind: kind as u8,
                        bytes: payload.len(),
                        safe_preview,
                    })
                })();
                sk.zeroize();
                res
            }
            MobileRequest::TerminalKeyInput {
                utf8,
                ctrl,
                alt,
                meta,
            } => {
                if session.surface == crate::SurfaceKind::TvKiosk {
                    Err(MobileError::TvRemoteConfirmRejected)
                } else {
                    session.terminal.ctrl_latched = ctrl;
                    session.terminal.alt_latched = alt;
                    session.terminal.meta_latched = meta;
                    session.terminal.push_speculative(&utf8);
                    Ok(MobileResponse::TerminalOverlayState {
                        speculative_utf8: session.terminal.speculative.clone(),
                        ctrl_latched: session.terminal.ctrl_latched,
                        alt_latched: session.terminal.alt_latched,
                        meta_latched: session.terminal.meta_latched,
                    })
                }
            }
            MobileRequest::TerminalDaemonSync { confirmed_utf8 } => {
                let _ = session.terminal.reconcile_daemon_echo(&confirmed_utf8);
                Ok(MobileResponse::TerminalOverlayState {
                    speculative_utf8: session.terminal.speculative.clone(),
                    ctrl_latched: session.terminal.ctrl_latched,
                    alt_latched: session.terminal.alt_latched,
                    meta_latched: session.terminal.meta_latched,
                })
            }
            MobileRequest::ToggleModifier { modifier } => {
                if session.surface == crate::SurfaceKind::TvKiosk {
                    Err(MobileError::TvRemoteConfirmRejected)
                } else {
                    match modifier {
                        0 => session.terminal.ctrl_latched = !session.terminal.ctrl_latched,
                        1 => session.terminal.alt_latched = !session.terminal.alt_latched,
                        2 => session.terminal.meta_latched = !session.terminal.meta_latched,
                        _ => {}
                    }
                    Ok(MobileResponse::TerminalOverlayState {
                        speculative_utf8: session.terminal.speculative.clone(),
                        ctrl_latched: session.terminal.ctrl_latched,
                        alt_latched: session.terminal.alt_latched,
                        meta_latched: session.terminal.meta_latched,
                    })
                }
            }
            MobileRequest::ReplayOfflineDrafts => {
                if session.surface == crate::SurfaceKind::TvKiosk {
                    Err(MobileError::TvRemoteConfirmRejected)
                } else {
                    let replayed = session.drafts.replay_once();
                    for draft in &replayed {
                        if let Ok(Some(response)) = session.outliner.apply_replayed_draft(draft) {
                            session.push_event(MobileEvent::OutlinerUpdated { response });
                        }
                    }
                    Ok(MobileResponse::OfflineDraftCount {
                        count: replayed.len(),
                    })
                }
            }
            MobileRequest::BuildApprovalPayload {
                approval_id,
                allow,
                device_id,
                nonce,
            } => {
                if session.surface == crate::SurfaceKind::TvKiosk {
                    Err(MobileError::TvRemoteConfirmRejected)
                } else {
                    validate_approval_field("approval_id", &approval_id)
                        .and_then(|()| validate_approval_field("device_id", &device_id))
                        .and_then(|()| validate_approval_field("nonce", &nonce))
                        .map(|()| MobileResponse::CanonicalApprovalPayload {
                            bytes_to_sign: format!(
                                "srx-approve-v1|{approval_id}|{allow}|{device_id}|{nonce}"
                            )
                            .into_bytes(),
                        })
                }
            }
            MobileRequest::LoadVerifiedMarketplaceSnapshot {
                snapshot_json,
                root_json,
                now_utc_secs,
            } => session
                .marketplace
                .load_verified_snapshot(&snapshot_json, &root_json, now_utc_secs)
                .map(
                    |(row_count, shard_count)| MobileResponse::MarketplaceSnapshotLoaded {
                        snapshot_version: session.marketplace.snapshot_version(),
                        revocation_epoch: session.marketplace.revocation_epoch(),
                        row_count,
                        shard_count,
                    },
                ),
            MobileRequest::QueryMarketplace {
                query,
                class,
                include_tombstone,
                limit,
            } => session
                .marketplace
                .query(&query, class.as_deref(), include_tombstone, limit)
                .map(|page| MobileResponse::MarketplaceSearchResult { page }),
            MobileRequest::EditorFrame { frame } => {
                if session.lifecycle == LifecyclePhase::SuspendNow {
                    Err(MobileError::Codec(
                        "cannot handle editor frame while suspended".to_owned(),
                    ))
                } else {
                    session
                        .editor_frames
                        .handle_request(frame)
                        .map(|(response, viewport)| {
                            if let Some(ref diff) = viewport {
                                session.push_event(MobileEvent::EditorViewportUpdated {
                                    diff: diff.clone(),
                                });
                            }
                            MobileResponse::EditorFrameReply { response, viewport }
                        })
                }
            }
            MobileRequest::SyncPluginState {
                safe_mode,
                plugins,
                slots,
            } => {
                let (plugin_count, valid_slot_count, rejected_slot_count) =
                    session.plugins.sync(safe_mode, plugins, slots);
                Ok(MobileResponse::PluginStateUpdated {
                    plugin_count,
                    valid_slot_count,
                    rejected_slot_count,
                    safe_mode,
                })
            }
            MobileRequest::GetPluginState => Ok(MobileResponse::PluginState {
                snapshot: session.plugins.snapshot(),
            }),
            MobileRequest::PlanPluginApproval {
                prompt,
                surface,
                voice_origin,
            } => crate::MobilePluginState::plan_approval(&prompt, surface, voice_origin)
                .map(|plan| MobileResponse::PluginApprovalPlanned { plan }),
            MobileRequest::ApplyMeshBanner {
                banner,
                egress_tier,
            } => {
                session
                    .posture
                    .apply_airgap(crate::AirgapSurfaceView::from_posture(
                        egress_tier,
                        srx_proto::HostRadioAdvisory::Partial,
                    ));
                session.posture.apply_mesh(banner);
                let stored = session.posture.mesh.clone();
                Ok(MobileResponse::MeshBannerUpdated {
                    badge_label: session.posture.mesh_badge_label(),
                    is_alert: stored.is_alert(),
                    banner: stored,
                })
            }
            MobileRequest::GetMeshBanner => Ok(MobileResponse::MeshBannerUpdated {
                badge_label: session.posture.mesh_badge_label(),
                is_alert: session.posture.mesh.is_alert(),
                banner: session.posture.mesh.clone(),
            }),
            MobileRequest::GetAppearance => Ok(MobileResponse::AppearanceSnapshot(
                session.appearance.snapshot(),
            )),
            MobileRequest::SetAppearance {
                theme_slug,
                cvd_safe,
                density_u8,
                fidelity_u8,
            } => session
                .appearance
                .apply(&theme_slug, cvd_safe, density_u8, fidelity_u8)
                .map(MobileResponse::AppearanceSnapshot),
            MobileRequest::ListThemes => Ok(MobileResponse::ThemeCatalog(
                crate::MobileAppearanceState::theme_catalog(),
            )),
            MobileRequest::SyncQuotaPool { snapshot } => {
                let prev_rev = session.quota_pool.quota_revision;
                if snapshot.quota_revision < prev_rev {
                    Err(MobileError::Codec(
                        "stale quota_revision rollback rejected".to_owned(),
                    ))
                } else {
                    let clean = sanitize_quota_pool_snapshot(&session.secrets, snapshot);
                    let rev = clean.quota_revision;
                    let account_count = clean.accounts.len();
                    let draining_count = clean.draining_accounts as usize;
                    let quarantined_count = clean.quarantined_accounts as usize;
                    let alert_active =
                        clean.quarantined_accounts > 0 || clean.draining_accounts > 0;
                    session.quota_pool = clean;
                    session.last_notified_quota_rev = session.last_notified_quota_rev.max(rev);
                    let cur = session.next_sync_cursor;
                    session.next_sync_cursor = session.next_sync_cursor.saturating_add(1);
                    if session.sync_log.len() >= MAX_SYNC_LOG_ENTRIES {
                        let _ = session.sync_log.pop_front();
                    }
                    session.sync_log.push_back(crate::MobileSyncBatchItem {
                        cursor: cur,
                        kind: "quota_pool".to_owned(),
                        summary: sanitize_mobile_label(
                            &session.secrets,
                            &format!(
                                "rev={rev} accts={account_count} draining={draining_count} quarantined={quarantined_count}"
                            ),
                            256,
                        ),
                    });
                    if rev != prev_rev {
                        session.push_event(MobileEvent::QuotaRevisionChanged {
                            revision: rev,
                            alert_active,
                        });
                    }
                    Ok(MobileResponse::QuotaPoolUpdated {
                        revision: rev,
                        account_count,
                        draining_count,
                        quarantined_count,
                    })
                }
            }
            MobileRequest::GetQuotaPool => Ok(MobileResponse::QuotaPoolState {
                snapshot: session.quota_pool.clone(),
            }),
            MobileRequest::PollSyncBatch { cursor, max_bytes } => {
                let ceiling = crate::MAX_MOBILE_SYNC_BATCH_BYTES.saturating_sub(1024);
                let budget = (max_bytes as usize).clamp(512, ceiling);
                let quota_revision = session.quota_pool.quota_revision;
                let base_overhead = postcard::to_allocvec(&MobileResponse::SyncBatch {
                    page: crate::MobileSyncBatchPage {
                        cursor,
                        next_cursor: Some(u64::MAX),
                        quota_revision,
                        items: Vec::new(),
                    },
                })
                .map(|b| b.len())
                .unwrap_or(64);
                let mut running_bytes = base_overhead.saturating_add(8);
                let mut items = Vec::new();
                let mut has_more = false;
                let mut last_cursor = cursor;
                let mut iter = session
                    .sync_log
                    .iter()
                    .filter(|e| e.cursor > cursor)
                    .peekable();
                while let Some(entry) = iter.next() {
                    let item_bytes = postcard::to_allocvec(entry)
                        .map(|b| b.len())
                        .unwrap_or(budget.saturating_add(1));
                    if items.is_empty() && base_overhead.saturating_add(item_bytes).saturating_add(8) > budget {
                        let mut trimmed = entry.clone();
                        let max_summary = budget.saturating_sub(base_overhead.saturating_add(64));
                        if trimmed.summary.len() > max_summary {
                            let mut end = max_summary;
                            while end > 0 && !trimmed.summary.is_char_boundary(end) {
                                end -= 1;
                            }
                            trimmed.summary.truncate(end);
                        }
                        last_cursor = trimmed.cursor;
                        items.push(trimmed);
                        has_more = iter.peek().is_some();
                        break;
                    }
                    if running_bytes.saturating_add(item_bytes) > budget {
                        has_more = true;
                        break;
                    }
                    items.push(entry.clone());
                    running_bytes = running_bytes.saturating_add(item_bytes);
                    last_cursor = entry.cursor;
                }
                while items.len() > 1 {
                    let probe = MobileResponse::SyncBatch {
                        page: crate::MobileSyncBatchPage {
                            cursor,
                            next_cursor: Some(last_cursor),
                            quota_revision,
                            items: items.clone(),
                        },
                    };
                    let encoded_len = postcard::to_allocvec(&probe)
                        .map(|b| b.len())
                        .unwrap_or(budget.saturating_add(1));
                    if encoded_len <= budget {
                        break;
                    }
                    let _ = items.pop();
                    has_more = true;
                    last_cursor = items.last().map_or(cursor, |it| it.cursor);
                }
                let next_cursor = if has_more { Some(last_cursor) } else { None };
                Ok(MobileResponse::SyncBatch {
                    page: crate::MobileSyncBatchPage {
                        cursor,
                        next_cursor,
                        quota_revision,
                        items,
                    },
                })
            }
            MobileRequest::IngestSseChunk { chunk } => {
                ingest_sse_chunk_into_session(session, &chunk)
            }
            MobileRequest::ApplyTerminalGridPatch { session_id, rows } => {
                let sanitized = crate::sanitize_terminal_grid_rows(rows, &session.secrets);
                session.push_event(MobileEvent::TerminalGridPatch {
                    session_id,
                    rows: sanitized,
                });
                Ok(MobileResponse::SseChunkApplied {
                    last_seq: session.sse_parser.last_seq(),
                    resync_required: false,
                })
            }
            MobileRequest::OutlinerFrame { frame } => {
                if session.lifecycle == LifecyclePhase::SuspendNow {
                    Err(MobileError::Codec(
                        "cannot process outliner frame while suspended".to_owned(),
                    ))
                } else {
                    session
                        .outliner
                        .handle_frame(frame, session.surface)
                        .map(|response| {
                            session.push_event(MobileEvent::OutlinerUpdated {
                                response: response.clone(),
                            });
                            MobileResponse::OutlinerFrameReply { response }
                        })
                }
            }
            MobileRequest::QueueOfflineOutlinerDraft {
                idempotency_key,
                body,
                requires_approval,
                target_vault_id,
                target_rel_path,
                capture_utc_date,
            } => {
                if session.surface == crate::SurfaceKind::TvKiosk {
                    Err(MobileError::TvRemoteConfirmRejected)
                } else if session.lifecycle == LifecyclePhase::SuspendNow {
                    Err(MobileError::Codec(
                        "cannot queue outliner draft while suspended".to_owned(),
                    ))
                } else {
                    session
                        .drafts
                        .enqueue_outliner(
                            idempotency_key,
                            body,
                            requires_approval,
                            target_vault_id,
                            target_rel_path,
                            capture_utc_date,
                        )
                        .map(|count| MobileResponse::DraftQueued { count })
                }
            }
            MobileRequest::SyncBgTasksSummary { mut summary } => {
                if summary.entries.len() > 64 {
                    summary.entries.truncate(64);
                    summary.truncated = true;
                }
                for entry in &mut summary.entries {
                    entry.id = sanitize_mobile_label(&session.secrets, &entry.id, 128);
                    entry.kind = sanitize_mobile_label(&session.secrets, &entry.kind, 32);
                    entry.label = sanitize_mobile_label(&session.secrets, &entry.label, 256);
                    entry.state = sanitize_mobile_label(&session.secrets, &entry.state, 64);
                }
                session.push_event(MobileEvent::BgTasksUpdated {
                    active_count: summary.active_count,
                    failed_count: summary.failed_count,
                });
                session.bg_tasks = summary.clone();
                Ok(MobileResponse::BgTasksSummaryState { summary })
            }
            MobileRequest::GetBgTasksSummary => Ok(MobileResponse::BgTasksSummaryState {
                summary: session.bg_tasks.clone(),
            }),
            MobileRequest::SyncMediaMeta { mut meta } => {
                meta.rel_path = sanitize_mobile_label(&session.secrets, &meta.rel_path, 512);
                meta.mime_type = sanitize_mobile_label(&session.secrets, &meta.mime_type, 128);
                session.media_meta = Some(meta.clone());
                Ok(MobileResponse::MediaMetaState { meta: Some(meta) })
            }
            MobileRequest::GetMediaMeta => Ok(MobileResponse::MediaMetaState {
                meta: session.media_meta.clone(),
            }),
            MobileRequest::SyncWorkerHealth { mut health } => {
                health.state = sanitize_mobile_label(&session.secrets, &health.state, 64);
                if health.state.is_empty() {
                    health.state = "Dormant".to_owned();
                }
                session.push_event(MobileEvent::WorkerHealthChanged {
                    state: health.state.clone(),
                    crash_trips: health.crash_trips,
                });
                session.worker_health = health.clone();
                Ok(MobileResponse::WorkerHealthState { health })
            }
            MobileRequest::GetWorkerHealth => Ok(MobileResponse::WorkerHealthState {
                health: session.worker_health.clone(),
            }),
            MobileRequest::SrsSummarySync {
                due_total,
                shown_count,
                lapsed_count,
            } => {
                session.srs_summary = (due_total, shown_count, lapsed_count);
                session.push_event(MobileEvent::SrsDueUpdated { due_total });
                Ok(MobileResponse::SrsSummaryState {
                    due_total,
                    shown_count,
                    lapsed_count,
                })
            }
            MobileRequest::GetSrsSummary => {
                let (due_total, shown_count, lapsed_count) = session.srs_summary;
                Ok(MobileResponse::SrsSummaryState {
                    due_total,
                    shown_count,
                    lapsed_count,
                })
            }
            MobileRequest::RoamFrame { op, payload_json } => {
                if payload_json.len() > 65_536 {
                    Err(MobileError::Codec(
                        "RoamFrame payload exceeds 64 KiB cap".to_owned(),
                    ))
                } else if !is_roam_opcode(op) {
                    Err(MobileError::Codec(
                        "RoamFrame opcode is outside Roam range".to_owned(),
                    ))
                } else if let Ok(text) = std::str::from_utf8(&payload_json) {
                    let parsed = if text.trim().is_empty() {
                        Ok(serde_json::Value::Null)
                    } else {
                        serde_json::from_str::<serde_json::Value>(text)
                    };
                    match parsed {
                        Err(_) => Err(MobileError::Codec(
                            "RoamFrame payload must be valid JSON".to_owned(),
                        )),
                        Ok(val) => {
                            let is_kiosk = session.surface == crate::SurfaceKind::TvKiosk
                                || payload_indicates_kiosk(&val);
                            if is_kiosk && !is_roam_kiosk_readonly_frame(op, &val) {
                                Err(MobileError::TvRemoteConfirmRejected)
                            } else {
                                if op == srx_proto::rpc_kind::CMD_ROAM_INBOX_LIST {
                                    session.push_event(MobileEvent::RoamInboxRequestReady {
                                        request_id: "pending".to_owned(),
                                        kind: 0,
                                    });
                                } else {
                                    session.push_event(MobileEvent::RoamUpdated {
                                        place_count: 1,
                                        pending_inbox: 0,
                                    });
                                }
                                Ok(MobileResponse::RoamFrameReply {
                                    op,
                                    payload_json: br#"{"ok":true}"#.to_vec(),
                                })
                            }
                        }
                    }
                } else {
                    Err(MobileError::Codec(
                        "RoamFrame payload must be valid UTF-8".to_owned(),
                    ))
                }
            }
            MobileRequest::TerminalApplyReadV2 { resp } => {
                let update = session.terminal.apply_session_read_v2(&resp);
                Ok(MobileResponse::TerminalReadV2State {
                    update: format!("{update:?}"),
                    generation: session.terminal.cursor.expected_generation(),
                    next_seq: session.terminal.cursor.after_seq(),
                    speculative_utf8: session.terminal.speculative.clone(),
                    confirmed_utf8: session.terminal.confirmed.clone(),
                    ctrl_latched: session.terminal.ctrl_latched,
                    alt_latched: session.terminal.alt_latched,
                    meta_latched: session.terminal.meta_latched,
                })
            }
            MobileRequest::SyncHostDiscovery { snapshot } => {
                if session.surface == crate::SurfaceKind::TvKiosk {
                    Err(MobileError::TvRemoteConfirmRejected)
                } else {
                    let prev_epoch = session.host_discovery.discovery_epoch;
                    if snapshot.discovery_epoch < prev_epoch {
                        Err(MobileError::Codec(
                            "stale discovery_epoch rollback rejected".to_owned(),
                        ))
                    } else {
                        let clean = sanitize_host_discovery_snapshot(&session.secrets, snapshot);
                        let discovery_epoch = clean.discovery_epoch;
                        let account_count = clean.accounts.len();
                        session.host_discovery = clean;
                        let cur = session.next_sync_cursor;
                        session.next_sync_cursor = session.next_sync_cursor.saturating_add(1);
                        if session.sync_log.len() >= MAX_SYNC_LOG_ENTRIES {
                            let _ = session.sync_log.pop_front();
                        }
                        session.sync_log.push_back(crate::MobileSyncBatchItem {
                            cursor: cur,
                            kind: "host_discovery".to_owned(),
                            summary: sanitize_mobile_label(
                                &session.secrets,
                                &format!("epoch={discovery_epoch} accts={account_count}"),
                                256,
                            ),
                        });
                        if discovery_epoch != prev_epoch {
                            session.push_event(MobileEvent::HostDiscoveryEpochChanged {
                                discovery_epoch,
                                account_count: u16::try_from(account_count).unwrap_or(u16::MAX),
                            });
                        }
                        Ok(MobileResponse::HostDiscoveryUpdated {
                            discovery_epoch,
                            account_count,
                        })
                    }
                }
            }
            MobileRequest::GetHostDiscovery => {
                if session.surface == crate::SurfaceKind::TvKiosk {
                    Err(MobileError::TvRemoteConfirmRejected)
                } else {
                    Ok(MobileResponse::HostDiscoveryState {
                        snapshot: session.host_discovery.clone(),
                    })
                }
            }
        };

        match resp_res {
            Ok(resp) => match postcard::to_allocvec(&resp) {
                Ok(encoded) => {
                    session.set_last_error(None);
                    // SAFETY: Checked non-null output pointers above.
                    unsafe { write_out_buf(encoded, out_ptr, out_len) };
                    SRX_MOBILE_OK
                }
                Err(e) => {
                    session.set_last_error(Some(e.to_string()));
                    SRX_MOBILE_ERR_INTERNAL
                }
            },
            Err(e) => {
                session.set_last_error(Some(e.to_string()));
                SRX_MOBILE_ERR_INTERNAL
            }
        }
    }))
    .unwrap_or(SRX_MOBILE_ERR_PANIC)
}

/// Pops one queued `postcard` [`MobileEvent`] for `handle` (writes null/0 when empty).
///
/// # Safety
/// `out_ptr` and `out_len` must be valid non-null writable pointers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_mobile_poll_event(
    handle: u64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_ptr.is_null()
            || out_len.is_null()
            || ptr::eq(out_ptr.cast::<()>(), out_len.cast::<()>())
        {
            return SRX_MOBILE_ERR_INVALID_ARG;
        }
        // SAFETY: Checked non-null and non-aliasing output pointers above.
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        if handle == 0 {
            return SRX_MOBILE_ERR_INVALID_HANDLE;
        }
        let Ok(mut map) = registry().lock() else {
            return SRX_MOBILE_ERR_INTERNAL;
        };
        let Some(session) = map.get_mut(&handle) else {
            return SRX_MOBILE_ERR_INVALID_HANDLE;
        };
        let Some(ev) = session.pop_event() else {
            return SRX_MOBILE_OK;
        };
        match postcard::to_allocvec(&ev) {
            Ok(encoded) => {
                // SAFETY: Checked non-null output pointers above.
                unsafe { write_out_buf(encoded, out_ptr, out_len) };
                SRX_MOBILE_OK
            }
            Err(e) => {
                session.set_last_error(Some(e.to_string()));
                SRX_MOBILE_ERR_INTERNAL
            }
        }
    }))
    .unwrap_or(SRX_MOBILE_ERR_PANIC)
}

/// Delivers a host lifecycle transition (`SuspendNow` clears transient buffers for `0xdead10cc` safety).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn srx_mobile_lifecycle(handle: u64, phase: u8) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle == 0 {
            return SRX_MOBILE_ERR_INVALID_HANDLE;
        }
        let Some(parsed) = LifecyclePhase::from_u8(phase) else {
            return SRX_MOBILE_ERR_INVALID_ARG;
        };
        let Ok(mut map) = registry().lock() else {
            return SRX_MOBILE_ERR_INTERNAL;
        };
        let Some(session) = map.get_mut(&handle) else {
            return SRX_MOBILE_ERR_INVALID_HANDLE;
        };
        session.lifecycle = parsed;
        match parsed {
            LifecyclePhase::SuspendNow => {
                // Preserve queued offline drafts and pending approvals across suspension; clear transient UI events.
                session.delta_events.clear();
                session
                    .control_events
                    .retain(|ev| matches!(ev, MobileEvent::ApprovalReady { .. }));
                session.set_last_error(None);
                session.push_event(MobileEvent::SuspendedCleanly);
            }
            LifecyclePhase::NetworkChange => {
                session.push_event(MobileEvent::NetworkResetRequired);
            }
            LifecyclePhase::Foreground | LifecyclePhase::BackgroundGrace => {
                session.push_event(MobileEvent::LifecycleChanged { phase: parsed });
            }
        }
        SRX_MOBILE_OK
    }))
    .unwrap_or(SRX_MOBILE_ERR_PANIC)
}

/// Returns the last UTF-8 error message for `handle` (writes null/0 when none).
///
/// # Safety
/// `out_ptr` and `out_len` must be valid non-null writable pointers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_mobile_last_error(
    handle: u64,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_ptr.is_null()
            || out_len.is_null()
            || ptr::eq(out_ptr.cast::<()>(), out_len.cast::<()>())
        {
            return SRX_MOBILE_ERR_INVALID_ARG;
        }
        // SAFETY: Checked non-null and non-aliasing output pointers above.
        unsafe {
            *out_ptr = ptr::null_mut();
            *out_len = 0;
        }
        if handle == 0 {
            return SRX_MOBILE_ERR_INVALID_HANDLE;
        }
        let Ok(map) = registry().lock() else {
            return SRX_MOBILE_ERR_INTERNAL;
        };
        let Some(session) = map.get(&handle) else {
            return SRX_MOBILE_ERR_INVALID_HANDLE;
        };
        let bytes = session
            .last_error
            .as_deref()
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default();
        // SAFETY: Checked non-null output pointers above.
        unsafe { write_out_buf(bytes, out_ptr, out_len) };
        SRX_MOBILE_OK
    }))
    .unwrap_or(SRX_MOBILE_ERR_PANIC)
}

/// Frees a buffer that `srx_mobile_send_frame`, `poll_event`, or `last_error` allocated.
///
/// # Safety
/// Pass `(ptr, len)` from an output buffer function of this crate. Do not free the same buffer twice.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_mobile_free_buf(ptr: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() || len == 0 || len > isize::MAX as usize {
            return;
        }
        // SAFETY: Caller contract guarantees `(ptr, len)` came from `Box::into_raw(boxed)`.
        unsafe {
            let slice = ptr::slice_from_raw_parts_mut(ptr, len);
            let mut boxed = Box::from_raw(slice);
            boxed.zeroize();
            drop(boxed);
        }
    }));
}

fn is_roam_opcode(op: u16) -> bool {
    use srx_proto::rpc_kind;
    matches!(
        op,
        rpc_kind::CMD_ROAM_PLACE_LIST
            | rpc_kind::CMD_ROAM_PLACE_UPSERT
            | rpc_kind::CMD_ROAM_THING_UPSERT
            | rpc_kind::CMD_ROAM_ROLE_SET
            | rpc_kind::CMD_ROAM_INVITE_LIST
            | rpc_kind::CMD_ROAM_INVITE_CREATE
            | rpc_kind::CMD_ROAM_INVITE_REVOKE
            | rpc_kind::CMD_ROAM_PRESENCE_SYNC
            | rpc_kind::CMD_ROAM_READ_MARK
            | rpc_kind::CMD_ROAM_INBOX_LIST
            | rpc_kind::CMD_ROAM_INBOX_RESPOND
            | rpc_kind::CMD_ROAM_STEPS_INFO
            | rpc_kind::CMD_ROAM_CANVAS_OP
            | rpc_kind::CMD_ROAM_HANDOFF_RESET
            | rpc_kind::CMD_ROAM_SEARCH_MESSAGES
            | rpc_kind::CMD_ROAM_ONBOARDING_SYNC
            | rpc_kind::CMD_ROAM_PLUGIN_LIST
            | rpc_kind::CMD_ROAM_PLUGIN_TOGGLE
            | rpc_kind::CMD_ROAM_PLUGIN_APPLY
            | rpc_kind::CMD_ROAM_DOCS_READ
            | rpc_kind::CMD_ROAM_PLACE_MOVE
            | rpc_kind::CMD_ROAM_PLACE_ARCHIVE
    )
}

fn is_roam_kiosk_readonly_frame(op: u16, parsed: &serde_json::Value) -> bool {
    use srx_proto::rpc_kind;
    match op {
        rpc_kind::CMD_ROAM_PLACE_LIST
        | rpc_kind::CMD_ROAM_INBOX_LIST
        | rpc_kind::CMD_ROAM_STEPS_INFO
        | rpc_kind::CMD_ROAM_SEARCH_MESSAGES
        | rpc_kind::CMD_ROAM_PLUGIN_LIST
        | rpc_kind::CMD_ROAM_DOCS_READ => true,
        rpc_kind::CMD_ROAM_PRESENCE_SYNC => {
            parsed.get("member").is_none_or(serde_json::Value::is_null)
        }
        rpc_kind::CMD_ROAM_CANVAS_OP => parsed
            .get("action")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|a| a.trim().eq_ignore_ascii_case("list")),
        _ => false,
    }
}

fn payload_indicates_kiosk(parsed: &serde_json::Value) -> bool {
    let Some(obj) = parsed.as_object() else {
        return false;
    };
    if obj.get("is_tv_kiosk").and_then(serde_json::Value::as_bool) == Some(true) {
        return true;
    }
    obj.get("surface")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| {
            let l = s.trim().to_ascii_lowercase();
            l.contains("kiosk") || l == "tv" || l.starts_with("tv_") || l.starts_with("tv-")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DeviceX25519Key, EncryptedPushBox, MobileApprovalCard, PushEventKind, StaticX25519Key,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
    use srx_proto::{PUSH_V2_AEAD_INFO, PUSH_V2_SALT_DOMAIN, push_box_aad, push_box_signing_bytes};

    #[test]
    fn ffi_rejects_present_approval_card_while_suspended() {
        let handle = srx_mobile_create();
        assert_ne!(handle, 0);
        assert_eq!(
            srx_mobile_lifecycle(handle, LifecyclePhase::SuspendNow as u8),
            SRX_MOBILE_OK
        );

        let card = MobileApprovalCard {
            request_id: [1u8; 16],
            scope_summary: "Approve test".to_owned(),
            impacted_files: 1,
            impacted_symbols: 1,
            prompt_options: vec!["Approve".to_owned(), "Deny".to_owned()],
            risk_badge: "Low".to_owned(),
            reversible: true,
        };
        let frame = postcard::to_allocvec(&MobileRequest::PresentApprovalCard { card })
            .unwrap_or_else(|e| panic!("encode frame: {e}"));
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `frame` is valid for `frame.len()` bytes and output pointers are valid and distinct.
        #[allow(unsafe_code)]
        let rc = unsafe {
            srx_mobile_send_frame(
                handle,
                frame.as_ptr(),
                frame.len(),
                &mut out_ptr,
                &mut out_len,
            )
        };
        assert_ne!(rc, SRX_MOBILE_OK);
        assert!(out_ptr.is_null());
        assert_eq!(out_len, 0);

        let mut ev_ptr: *mut u8 = ptr::null_mut();
        let mut ev_len: usize = 0;
        // SAFETY: Output pointers are valid, aligned, writable, and distinct.
        #[allow(unsafe_code)]
        let poll_rc = unsafe { srx_mobile_poll_event(handle, &mut ev_ptr, &mut ev_len) };
        assert_eq!(poll_rc, SRX_MOBILE_OK);
        if !ev_ptr.is_null() {
            // SAFETY: `srx_mobile_poll_event` returned an initialized heap buffer of `ev_len` bytes.
            #[allow(unsafe_code)]
            let slice = unsafe { std::slice::from_raw_parts(ev_ptr, ev_len) };
            let ev: MobileEvent =
                postcard::from_bytes(slice).unwrap_or_else(|e| panic!("decode event: {e}"));
            // SAFETY: `(ev_ptr, ev_len)` was returned by `srx_mobile_poll_event` and is freed once.
            #[allow(unsafe_code)]
            unsafe {
                srx_mobile_free_buf(ev_ptr, ev_len);
            }
            assert_eq!(ev, MobileEvent::SuspendedCleanly);
        }
        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
    }

    #[test]
    fn approval_ready_is_never_evicted_by_delta_viewport_bursts() {
        let mut session = MobileSession::new();
        let req_id = [0x42u8; 16];
        session.push_event(MobileEvent::ApprovalReady { request_id: req_id });

        let sample_diff = crate::frames::EditorViewportDiff {
            doc_id: "doc-1".to_owned(),
            rev: 1,
            first_line: 0,
            lines: vec!["line".to_owned()],
        };
        for rev in 1..=(MAX_PENDING_EVENTS + 500) {
            let mut diff = sample_diff.clone();
            diff.rev = rev as u64;
            session.push_event(MobileEvent::EditorViewportUpdated { diff });
        }

        assert_eq!(session.delta_events.len(), MAX_PENDING_EVENTS);
        assert_eq!(
            session.pop_event(),
            Some(MobileEvent::ApprovalReady { request_id: req_id })
        );
        let first_delta = session.pop_event();
        assert!(matches!(
            first_delta,
            Some(MobileEvent::EditorViewportUpdated { ref diff }) if diff.rev == 501
        ));
    }

    struct TestKeyLen(usize);
    impl KeyType for TestKeyLen {
        fn len(&self) -> usize {
            self.0
        }
    }

    #[allow(unsafe_code)]
    fn call_frame(handle: u64, req: &MobileRequest) -> Result<MobileResponse, i32> {
        let encoded = postcard::to_allocvec(req).map_err(|_| SRX_MOBILE_ERR_INTERNAL)?;
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `encoded` is a valid slice and `out_ptr`/`out_len` are valid non-null stack pointers.
        let status = unsafe {
            srx_mobile_send_frame(
                handle,
                encoded.as_ptr(),
                encoded.len(),
                &mut out_ptr,
                &mut out_len,
            )
        };
        if status != SRX_MOBILE_OK {
            return Err(status);
        }
        // SAFETY: `srx_mobile_send_frame` returned OK with an allocated `(out_ptr, out_len)` buffer.
        let slice = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };
        let resp: MobileResponse =
            postcard::from_bytes(slice).map_err(|_| SRX_MOBILE_ERR_DECODE)?;
        // SAFETY: `(out_ptr, out_len)` was returned by `srx_mobile_send_frame` and is freed once here.
        unsafe { srx_mobile_free_buf(out_ptr, out_len) };
        Ok(resp)
    }

    #[cfg_attr(
        miri,
        ignore = "ring C/asm FFI (OPENSSL_cpuid_setup) is unsupported by Miri"
    )]
    #[test]
    fn ffi_terminal_drafts_approval_and_push_decrypt() -> Result<(), Box<dyn std::error::Error>> {
        let handle = srx_mobile_create();
        assert_ne!(handle, 0);

        // Terminal speculative input + modifier latch + daemon sync
        let r1 = call_frame(
            handle,
            &MobileRequest::TerminalKeyInput {
                utf8: "ls".to_owned(),
                ctrl: true,
                alt: false,
                meta: false,
            },
        )
        .map_err(|c| format!("terminal input err {c}"))?;
        assert!(matches!(
            r1,
            MobileResponse::TerminalOverlayState {
                ref speculative_utf8,
                ctrl_latched: true,
                ..
            } if speculative_utf8 == "ls"
        ));

        let r2 = call_frame(handle, &MobileRequest::ToggleModifier { modifier: 1 })
            .map_err(|c| format!("toggle err {c}"))?;
        assert!(matches!(
            r2,
            MobileResponse::TerminalOverlayState {
                alt_latched: true,
                ..
            }
        ));

        let r3 = call_frame(
            handle,
            &MobileRequest::TerminalDaemonSync {
                confirmed_utf8: "ls".to_owned(),
            },
        )
        .map_err(|c| format!("sync err {c}"))?;
        assert!(matches!(
            r3,
            MobileResponse::TerminalOverlayState {
                ref speculative_utf8,
                ..
            } if speculative_utf8.is_empty()
        ));

        // TerminalApplyReadV2 appends output then zeroizes speculative/confirmed on reset.
        let _ = call_frame(
            handle,
            &MobileRequest::TerminalKeyInput {
                utf8: "pwd".to_owned(),
                ctrl: false,
                alt: false,
                meta: false,
            },
        )
        .map_err(|c| format!("terminal v2 input err {c}"))?;
        let v2_append = call_frame(
            handle,
            &MobileRequest::TerminalApplyReadV2 {
                resp: srx_proto::SessionReadV2Resp {
                    session_id: "s1".to_owned(),
                    generation: 10,
                    next_seq: 6,
                    oldest_available_seq: 0,
                    truncated: false,
                    data_utf8: "ok".to_owned(),
                    alive: true,
                    exit_code: None,
                },
            },
        )
        .map_err(|c| format!("terminal v2 append err {c}"))?;
        assert!(matches!(
            v2_append,
            MobileResponse::TerminalReadV2State {
                ref update,
                generation: Some(10),
                next_seq: 6,
                ..
            } if update == "Append"
        ));
        let v2_reset = call_frame(
            handle,
            &MobileRequest::TerminalApplyReadV2 {
                resp: srx_proto::SessionReadV2Resp {
                    session_id: "s1".to_owned(),
                    generation: 11,
                    next_seq: 1,
                    oldest_available_seq: 0,
                    truncated: false,
                    data_utf8: String::new(),
                    alive: true,
                    exit_code: None,
                },
            },
        )
        .map_err(|c| format!("terminal v2 reset err {c}"))?;
        assert!(matches!(
            v2_reset,
            MobileResponse::TerminalReadV2State {
                ref update,
                generation: Some(11),
                next_seq: 1,
                ref speculative_utf8,
                ref confirmed_utf8,
                ..
            } if update == "Reset(GenerationChanged)"
                && speculative_utf8.is_empty()
                && confirmed_utf8.is_empty()
        ));

        // Offline drafts survive SuspendNow
        let _ = call_frame(
            handle,
            &MobileRequest::QueueOfflineDraft {
                idempotency_key: srx_proto::IdempotencyKey([0x11; 16]),
                body: "queued prompt".to_owned(),
                requires_approval: false,
            },
        )
        .map_err(|c| format!("draft err {c}"))?;
        assert_eq!(
            srx_mobile_lifecycle(handle, LifecyclePhase::SuspendNow as u8),
            SRX_MOBILE_OK
        );
        let count_resp = call_frame(handle, &MobileRequest::ReplayOfflineDrafts)
            .map_err(|c| format!("replay err {c}"))?;
        assert!(matches!(
            count_resp,
            MobileResponse::OfflineDraftCount { count: 1 }
        ));

        // Canonical approval payload matches srxd format
        let payload_resp = call_frame(
            handle,
            &MobileRequest::BuildApprovalPayload {
                approval_id: "a-1".to_owned(),
                allow: true,
                device_id: "d-1".to_owned(),
                nonce: "n-1".to_owned(),
            },
        )
        .map_err(|c| format!("approval payload err {c}"))?;
        assert!(matches!(
            payload_resp,
            MobileResponse::CanonicalApprovalPayload { ref bytes_to_sign }
            if bytes_to_sign == b"srx-approve-v1|a-1|true|d-1|n-1"
        ));

        // Real v2 X25519 + HKDF-SHA256 + ChaCha20-Poly1305 push box decryption over FFI
        let sender_sign = SigningKey::from_bytes(&[0x33; 32]);
        let sender_node_id = sender_sign.verifying_key().to_bytes();
        let recipient_sk = [0x55; 32];
        let recipient = StaticX25519Key::from_secret_bytes(recipient_sk);
        let ephem_sk = [0x77; 32];
        let ephem = StaticX25519Key::from_secret_bytes(ephem_sk);
        let box_id = [0x01; 16];
        let device_id = [0x02; 16];
        let nonce = [0x03; 12];
        let now_ns = 1_000_000_000_i64;
        let expires_ns = now_ns + 60_000_000_000_i64;

        let shared = ephem.agree_x25519(&recipient.public_key())?;
        let mut salt_in = Vec::new();
        salt_in.extend_from_slice(PUSH_V2_SALT_DOMAIN);
        salt_in.extend_from_slice(&sender_node_id);
        salt_in.extend_from_slice(&device_id);
        salt_in.extend_from_slice(&ephem.public_key());
        salt_in.extend_from_slice(&box_id);
        salt_in.extend_from_slice(&nonce);
        let salt = Salt::new(HKDF_SHA256, &salt_in);
        let prk = salt.extract(shared.as_ref());
        let mut aead_key = [0u8; 32];
        prk.expand(&[PUSH_V2_AEAD_INFO], TestKeyLen(32))
            .map_err(|_| "hkdf expand failed")?
            .fill(&mut aead_key)
            .map_err(|_| "hkdf fill failed")?;

        let mut push_box = EncryptedPushBox {
            version: 2,
            box_id,
            device_id,
            sender_node_id,
            sender_ephemeral_x25519: ephem.public_key(),
            nonce,
            expires_ns,
            ciphertext: Vec::new(),
            ed25519_sig: [0u8; 64],
        };
        let mut buf = Vec::new();
        buf.push(PushEventKind::Permission as u8);
        buf.extend_from_slice(b"Approve build?");
        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, &aead_key).map_err(|_| "unbound key failed")?;
        let key = LessSafeKey::new(unbound);
        let aad = push_box_aad(&push_box);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            &mut buf,
        )
        .map_err(|_| "seal failed")?;
        push_box.ciphertext = buf;
        let signed = push_box_signing_bytes(&push_box);
        push_box.ed25519_sig = sender_sign.sign(&signed).to_bytes();
        let sealed_bytes = postcard::to_allocvec(&push_box)?;

        let dec = call_frame(
            handle,
            &MobileRequest::DecryptPushBox {
                sealed_box: sealed_bytes.clone(),
                recipient_secret_key: recipient_sk,
                expected_sender_node_id: sender_node_id,
                expected_device_id: device_id,
                now_ns,
            },
        )
        .map_err(|c| format!("decrypt err {c}"))?;
        assert!(matches!(
            dec,
            MobileResponse::DecryptedPushSummary {
                kind: 1,
                ref safe_preview,
                ..
            } if safe_preview == "Approve build?"
        ));

        // Replay must fail closed.
        assert!(
            call_frame(
                handle,
                &MobileRequest::DecryptPushBox {
                    sealed_box: sealed_bytes,
                    recipient_secret_key: recipient_sk,
                    expected_sender_node_id: sender_node_id,
                    expected_device_id: device_id,
                    now_ns,
                },
            )
            .is_err()
        );

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    #[test]
    fn ffi_marketplace_snapshot_verify_query_tamper_and_sanitization() -> Result<(), String> {
        use srx_policy::hub::{
            HubSnapshotSigningKeys, HubSnapshotVersions, build_signed_hub_snapshot, mirror_locator,
            sha256_hex_lower,
        };
        use srx_proto::{
            HUB_SNAPSHOT_SCHEMA_VERSION, HubArtifactClass, HubManifest, MarketCatalogRowDto,
            MarketSearchResp, MarketShardInfoDto, TufRevocationMetadata, TufRoleDelegation,
            TufRootMetadata,
        };
        use std::collections::BTreeMap;

        let key_hex = |sk: &ed25519_dalek::SigningKey| -> String {
            sk.verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let root_a = ed25519_dalek::SigningKey::from_bytes(&[71u8; 32]);
        let root_b = ed25519_dalek::SigningKey::from_bytes(&[72u8; 32]);
        let ts = ed25519_dalek::SigningKey::from_bytes(&[73u8; 32]);
        let snap = ed25519_dalek::SigningKey::from_bytes(&[74u8; 32]);
        let rev_key = ed25519_dalek::SigningKey::from_bytes(&[75u8; 32]);
        let skills = ed25519_dalek::SigningKey::from_bytes(&[76u8; 32]);

        let mut keys = BTreeMap::new();
        keys.insert("root-a".to_owned(), key_hex(&root_a));
        keys.insert("root-b".to_owned(), key_hex(&root_b));
        keys.insert("ts-1".to_owned(), key_hex(&ts));
        keys.insert("snap-1".to_owned(), key_hex(&snap));
        keys.insert("rev-1".to_owned(), key_hex(&rev_key));
        keys.insert("skills-1".to_owned(), key_hex(&skills));
        let mut target_deleg = BTreeMap::new();
        target_deleg.insert(
            HubArtifactClass::Skill,
            TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["skills-1".to_owned()],
            },
        );
        let now = 1_800_000_000i64;
        let exp = now + 3600;
        let root = TufRootMetadata {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            version: 1,
            expires_utc_secs: exp,
            keys,
            root: TufRoleDelegation {
                threshold: 2,
                key_ids: vec!["root-a".to_owned(), "root-b".to_owned()],
            },
            timestamp: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["ts-1".to_owned()],
            },
            snapshot: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["snap-1".to_owned()],
            },
            revocation: TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["rev-1".to_owned()],
            },
            targets: target_deleg,
        };
        let rev = TufRevocationMetadata {
            epoch: 9,
            expires_utc_secs: exp,
            revoked_key_ids: vec![],
            revoked_manifest_sha256s: vec![],
        };
        let manifests = vec![
            HubManifest {
                schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
                id: "skills/lint-fast".to_owned(),
                class: HubArtifactClass::Skill,
                version: "1.2.0".to_owned(),
                license_spdx: "MIT".to_owned(),
                sha256: sha256_hex_lower(b"lint-fast"),
                byte_size: 1024,
                chunk_size: 0,
                chunk_sha256s: vec![],
                mirrors: vec![mirror_locator(
                    "https://hub.sharbh.dev/skills/lint-fast.tar",
                    None,
                    "r2",
                )],
                canonical_chat_template: None,
                is_blind_holdout: false,
                wasi_capability_proof: None,
            },
            HubManifest {
                schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
                id: "skills/alpha-lint".to_owned(),
                class: HubArtifactClass::Skill,
                version: "0.9.0".to_owned(),
                license_spdx: "Apache-2.0".to_owned(),
                sha256: sha256_hex_lower(b"alpha-lint"),
                byte_size: 2048,
                chunk_size: 0,
                chunk_sha256s: vec![],
                mirrors: vec![mirror_locator(
                    "https://hub.sharbh.dev/skills/alpha-lint.tar",
                    None,
                    "r2",
                )],
                canonical_chat_template: None,
                is_blind_holdout: false,
                wasi_capability_proof: None,
            },
        ];
        let mut t_keys = BTreeMap::new();
        t_keys.insert(HubArtifactClass::Skill, vec![("skills-1", &skills)]);
        let mut t_vers = BTreeMap::new();
        t_vers.insert(HubArtifactClass::Skill, 1);
        let snap_pkg = build_signed_hub_snapshot(
            &root,
            &rev,
            &manifests,
            &HubSnapshotVersions {
                generated_utc_secs: now,
                expires_utc_secs: exp,
                timestamp_version: 2,
                snapshot_version: 4,
                targets_versions: t_vers,
            },
            &HubSnapshotSigningKeys {
                root: vec![("root-a", &root_a), ("root-b", &root_b)],
                timestamp: vec![("ts-1", &ts)],
                snapshot: vec![("snap-1", &snap)],
                revocation: vec![("rev-1", &rev_key)],
                targets: t_keys,
            },
        )
        .map_err(|e| format!("build snapshot: {e}"))?;
        let root_json = serde_json::to_vec(&root).map_err(|e| format!("root json: {e}"))?;
        let snap_json = serde_json::to_vec(&snap_pkg).map_err(|e| format!("snap json: {e}"))?;

        let handle = srx_mobile_create();
        assert_ne!(handle, 0);

        let loaded = call_frame(
            handle,
            &MobileRequest::LoadVerifiedMarketplaceSnapshot {
                snapshot_json: snap_json.clone(),
                root_json: root_json.clone(),
                now_utc_secs: now,
            },
        )
        .map_err(|c| format!("load err {c}"))?;
        assert!(matches!(
            loaded,
            MobileResponse::MarketplaceSnapshotLoaded {
                snapshot_version: 4,
                revocation_epoch: 9,
                row_count: 2,
                shard_count: 0,
            }
        ));

        let queried = call_frame(
            handle,
            &MobileRequest::QueryMarketplace {
                query: "lint".to_owned(),
                class: Some("skill".to_owned()),
                include_tombstone: false,
                limit: 10,
            },
        )
        .map_err(|c| format!("query err {c}"))?;
        let MobileResponse::MarketplaceSearchResult { page } = queried else {
            return Err("unexpected marketplace response variant".to_owned());
        };
        assert_eq!(page.total_matched, 2);
        assert_eq!(page.rows[0].id, "skills/alpha-lint");
        assert_eq!(
            page.rows[0].install_command.as_deref(),
            Some("srx plugin add hub/skills/alpha-lint@0.9.0")
        );

        // Expired snapshot rejected with non-empty last_error.
        assert!(
            call_frame(
                handle,
                &MobileRequest::LoadVerifiedMarketplaceSnapshot {
                    snapshot_json: snap_json.clone(),
                    root_json: root_json.clone(),
                    now_utc_secs: exp + 60,
                },
            )
            .is_err()
        );
        // Tampered snapshot rejected cleanly.
        let mut tampered = snap_json;
        tampered.push(b'X');
        assert!(
            call_frame(
                handle,
                &MobileRequest::LoadVerifiedMarketplaceSnapshot {
                    snapshot_json: tampered,
                    root_json,
                    now_utc_secs: now,
                },
            )
            .is_err()
        );
        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);

        // Direct catalog sanitization, Blocked/Tombstone suppression, Yanked preservation, <= 100 cap.
        let mut rows = vec![
            MarketCatalogRowDto {
                coordinate: "hub/skills/a@1.0.0".to_owned(),
                id: "skills/a".to_owned(),
                class: "skill".to_owned(),
                version: "1.0.0".to_owned(),
                summary: "Clean\u{202E}\x07 ok".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: "signed_manifest".to_owned(),
                status: "yanked".to_owned(),
                byte_size: 10,
                sha256: "aa".repeat(32),
                install_command: Some("srx plugin add hub/skills/a@1.0.0".to_owned()),
            },
            MarketCatalogRowDto {
                coordinate: "hub/skills/b@1.0.0".to_owned(),
                id: "skills/b".to_owned(),
                class: "skill".to_owned(),
                version: "1.0.0".to_owned(),
                summary: "Blocked".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: "blocked".to_owned(),
                status: "active".to_owned(),
                byte_size: 10,
                sha256: "bb".repeat(32),
                install_command: Some("srx plugin add hub/skills/b@1.0.0".to_owned()),
            },
            MarketCatalogRowDto {
                coordinate: "hub/skills/c@1.0.0".to_owned(),
                id: "skills/c".to_owned(),
                class: "skill".to_owned(),
                version: "1.0.0".to_owned(),
                summary: "Tomb".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: "signed_manifest".to_owned(),
                status: "tombstone".to_owned(),
                byte_size: 10,
                sha256: "cc".repeat(32),
                install_command: Some("srx plugin add hub/skills/c@1.0.0".to_owned()),
            },
        ];
        for i in 0..105 {
            rows.push(MarketCatalogRowDto {
                coordinate: format!("hub/skills/extra-{i}@1.0.0"),
                id: format!("skills/extra-{i}"),
                class: "skill".to_owned(),
                version: "1.0.0".to_owned(),
                summary: "Extra".to_owned(),
                license_spdx: "MIT".to_owned(),
                trust_tier: "signed_manifest".to_owned(),
                status: "active".to_owned(),
                byte_size: 10,
                sha256: "dd".repeat(32),
                install_command: None,
            });
        }
        let mut catalog = crate::MobileMarketplaceCatalog::default();
        catalog.load_search_response(&MarketSearchResp {
            tap: "hub".to_owned(),
            snapshot_version: 5,
            revocation_epoch: 3,
            total_matched: rows.len() as u32,
            rows,
            shards: vec![MarketShardInfoDto {
                shard_id: "skills-p0".to_owned(),
                facet: "skill".to_owned(),
                page: 0,
                row_count: 100,
                gzip_bytes: 512,
                sha256: "ee".repeat(32),
            }],
            source: "verified_display_shard".to_owned(),
        });
        let def_page = catalog
            .query("", None, false, 100)
            .map_err(|e| format!("def query: {e}"))?;
        assert_eq!(def_page.total_matched, 99);
        assert!(def_page.rows.iter().all(|r| r.status != "tombstone"));
        let row_a = def_page
            .rows
            .iter()
            .find(|r| r.id == "skills/a")
            .ok_or_else(|| "missing skills/a".to_owned())?;
        assert_eq!(row_a.summary, "Clean ok");
        assert!(row_a.install_command.is_some());
        let row_b = def_page
            .rows
            .iter()
            .find(|r| r.id == "skills/b")
            .ok_or_else(|| "missing skills/b".to_owned())?;
        assert!(row_b.install_command.is_none());

        let all_page = catalog
            .query("", None, true, 100)
            .map_err(|e| format!("all query: {e}"))?;
        assert_eq!(all_page.total_matched, 100);
        let row_c = all_page
            .rows
            .iter()
            .find(|r| r.id == "skills/c")
            .ok_or_else(|| "missing skills/c".to_owned())?;
        assert!(row_c.install_command.is_none());
        Ok(())
    }

    #[test]
    fn ffi_editor_frames_and_oversize_draft_error() -> Result<(), Box<dyn std::error::Error>> {
        let mut drafts = OfflineDraftQueue::new();
        assert_eq!(
            drafts.enqueue(
                srx_proto::IdempotencyKey([0x44; 16]),
                "a".repeat(crate::MAX_DRAFT_BODY_BYTES + 1),
                false,
            ),
            Err(MobileError::DraftTooLarge {
                bytes: crate::MAX_DRAFT_BODY_BYTES + 1,
                max_bytes: crate::MAX_DRAFT_BODY_BYTES,
            })
        );

        let handle = srx_mobile_create();
        assert_ne!(handle, 0);

        let open_reply = call_frame(
            handle,
            &MobileRequest::EditorFrame {
                frame: crate::EditorFrameRequest::Open {
                    path: "src/lib.rs".to_owned(),
                },
            },
        )
        .map_err(|c| format!("open frame err {c}"))?;
        let doc_id = match open_reply {
            MobileResponse::EditorFrameReply {
                response: crate::EditorFrameResponse::Ack { doc_id, rev: 0 },
                viewport: Some(_),
            } => doc_id,
            other => panic!("unexpected open reply: {other:?}"),
        };

        let mut ev_ptr: *mut u8 = ptr::null_mut();
        let mut ev_len: usize = 0;
        // SAFETY: Output pointers are valid, aligned, writable, and distinct.
        #[allow(unsafe_code)]
        let rc = unsafe { srx_mobile_poll_event(handle, &mut ev_ptr, &mut ev_len) };
        assert_eq!(rc, SRX_MOBILE_OK);
        assert!(!ev_ptr.is_null());
        // SAFETY: `srx_mobile_poll_event` returned an initialized heap buffer of `ev_len` bytes.
        #[allow(unsafe_code)]
        let ev_slice = unsafe { std::slice::from_raw_parts(ev_ptr, ev_len) };
        let open_ev: MobileEvent = postcard::from_bytes(ev_slice)?;
        // SAFETY: `(ev_ptr, ev_len)` was returned by `srx_mobile_poll_event` and is freed once.
        #[allow(unsafe_code)]
        unsafe {
            srx_mobile_free_buf(ev_ptr, ev_len)
        };
        assert!(matches!(
            open_ev,
            MobileEvent::EditorViewportUpdated { ref diff } if diff.doc_id == doc_id && diff.rev == 0
        ));

        let apply_reply = call_frame(
            handle,
            &MobileRequest::EditorFrame {
                frame: crate::EditorFrameRequest::ApplyOp {
                    doc_id: doc_id.clone(),
                    base_rev: 0,
                    op_bytes: b"pub fn ok() {}\n".to_vec(),
                },
            },
        )
        .map_err(|c| format!("apply frame err {c}"))?;
        assert!(matches!(
            apply_reply,
            MobileResponse::EditorFrameReply {
                response: crate::EditorFrameResponse::Ack { rev: 1, .. },
                viewport: Some(ref vp),
            } if vp.lines == vec!["pub fn ok() {}".to_owned()]
        ));

        let mut ev2_ptr: *mut u8 = ptr::null_mut();
        let mut ev2_len: usize = 0;
        // SAFETY: Output pointers are valid, aligned, writable, and distinct.
        #[allow(unsafe_code)]
        let rc2 = unsafe { srx_mobile_poll_event(handle, &mut ev2_ptr, &mut ev2_len) };
        assert_eq!(rc2, SRX_MOBILE_OK);
        assert!(!ev2_ptr.is_null());
        // SAFETY: `srx_mobile_poll_event` returned an initialized heap buffer of `ev2_len` bytes.
        #[allow(unsafe_code)]
        let ev2_slice = unsafe { std::slice::from_raw_parts(ev2_ptr, ev2_len) };
        let apply_ev: MobileEvent = postcard::from_bytes(ev2_slice)?;
        // SAFETY: `(ev2_ptr, ev2_len)` was returned by `srx_mobile_poll_event` and is freed once.
        #[allow(unsafe_code)]
        unsafe {
            srx_mobile_free_buf(ev2_ptr, ev2_len)
        };
        assert!(matches!(
            apply_ev,
            MobileEvent::EditorViewportUpdated { ref diff } if diff.doc_id == doc_id && diff.rev == 1
        ));

        let secret_res = call_frame(
            handle,
            &MobileRequest::EditorFrame {
                frame: crate::EditorFrameRequest::ApplyOp {
                    doc_id: doc_id.clone(),
                    base_rev: 1,
                    op_bytes: b"ghp_1234567890abcdefghijklmnop".to_vec(),
                },
            },
        );
        assert_eq!(secret_res, Err(SRX_MOBILE_ERR_INTERNAL));

        let big_draft = call_frame(
            handle,
            &MobileRequest::QueueOfflineDraft {
                idempotency_key: srx_proto::IdempotencyKey([0x55; 16]),
                body: "x".repeat(crate::MAX_DRAFT_BODY_BYTES + 1),
                requires_approval: false,
            },
        );
        assert_eq!(big_draft, Err(SRX_MOBILE_ERR_INTERNAL));

        let wave7d_apply = call_frame(
            handle,
            &MobileRequest::EditorFrame {
                frame: crate::EditorFrameRequest::ApplyOp {
                    doc_id: doc_id.clone(),
                    base_rev: 1,
                    op_bytes: b"fn mobile_find() {}\nlet x = mobile_find();\n".to_vec(),
                },
            },
        )
        .map_err(|c| format!("wave7d apply err {c}"))?;
        assert!(matches!(
            wave7d_apply,
            MobileResponse::EditorFrameReply {
                response: crate::EditorFrameResponse::Ack { rev: 2, .. },
                viewport: Some(_),
            }
        ));
        let find_reply = call_frame(
            handle,
            &MobileRequest::EditorFrame {
                frame: crate::EditorFrameRequest::Find {
                    doc_id: doc_id.clone(),
                    query: "mobile_find".to_owned(),
                    case_sensitive: true,
                    whole_word: true,
                },
            },
        )
        .map_err(|c| format!("find frame err {c}"))?;
        assert!(matches!(
            find_reply,
            MobileResponse::EditorFrameReply {
                response: crate::EditorFrameResponse::FindResult {
                    total_matches: 2,
                    active_index: 1,
                    ..
                },
                viewport: Some(_),
            }
        ));
        let status_reply = call_frame(
            handle,
            &MobileRequest::EditorFrame {
                frame: crate::EditorFrameRequest::GetStatus {
                    doc_id: doc_id.clone(),
                },
            },
        )
        .map_err(|c| format!("status frame err {c}"))?;
        assert!(matches!(
            status_reply,
            MobileResponse::EditorFrameReply {
                response: crate::EditorFrameResponse::Status(ref st),
                viewport: None,
            } if st.find_matches == 2 && st.line == 1 && st.rev == 2
        ));

        assert_eq!(
            srx_mobile_lifecycle(handle, LifecyclePhase::SuspendNow as u8),
            SRX_MOBILE_OK
        );
        let suspended_res = call_frame(
            handle,
            &MobileRequest::EditorFrame {
                frame: crate::EditorFrameRequest::GotoQuery {
                    query: "lib.rs".to_owned(),
                },
            },
        );
        assert_eq!(suspended_res, Err(SRX_MOBILE_ERR_INTERNAL));
        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    fn send_roundtrip(handle: u64, req: &MobileRequest) -> Result<MobileResponse, String> {
        let frame = postcard::to_allocvec(req).map_err(|e| format!("encode req: {e}"))?;
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `frame` is valid for `frame.len()` bytes and output pointers are valid and distinct.
        #[allow(unsafe_code)]
        let rc = unsafe {
            srx_mobile_send_frame(
                handle,
                frame.as_ptr(),
                frame.len(),
                &mut out_ptr,
                &mut out_len,
            )
        };
        if rc != SRX_MOBILE_OK {
            return Err(format!("srx_mobile_send_frame failed with rc={rc}"));
        }
        // SAFETY: Non-null output buffer was returned by `srx_mobile_send_frame` and is freed below.
        #[allow(unsafe_code)]
        let resp: MobileResponse = unsafe {
            let slice = std::slice::from_raw_parts(out_ptr, out_len);
            let parsed = postcard::from_bytes(slice).map_err(|e| format!("decode resp: {e}"));
            srx_mobile_free_buf(out_ptr, out_len);
            parsed?
        };
        Ok(resp)
    }

    #[test]
    fn ffi_plugin_slots_validate_sanitize_and_plan_approvals() -> Result<(), String> {
        use srx_proto::{
            PluginCrlState, PluginLifecycleState, PluginSummaryDto, TrustRank, UiSlotNode,
            UiSlotTree,
        };

        let handle = srx_mobile_create();
        if handle == 0 {
            return Err("srx_mobile_create returned 0".to_owned());
        }

        let plugins = vec![PluginSummaryDto {
            plugin_id: "acme/status".to_owned(),
            bundle_cas_digest: "ab".repeat(32),
            scope: "workspace".to_owned(),
            state: PluginLifecycleState::Active,
            trust_rank: TrustRank::VerifiedArtifact,
            license_spdx: "Apache-2.0".to_owned(),
            source_uri: "hub/acme/status@1.0.0".to_owned(),
            tap_id: Some("hub".to_owned()),
            crl_state: PluginCrlState::UnboundLocal,
        }];
        let valid_slot = UiSlotTree {
            schema_version: 1,
            plugin_id: "acme/status".to_owned(),
            slot_id: "panel.main".to_owned(),
            title: "Status Panel".to_owned(),
            nodes: vec![
                UiSlotNode::Heading("Build Health".to_owned()),
                UiSlotNode::Text("All checks green".to_owned()),
            ],
        };
        let bad_slot = UiSlotTree {
            schema_version: 99,
            plugin_id: "acme/bad".to_owned(),
            slot_id: "panel.bad".to_owned(),
            title: "Invalid Schema".to_owned(),
            nodes: vec![UiSlotNode::Text("Drop me".to_owned())],
        };

        let updated = send_roundtrip(
            handle,
            &MobileRequest::SyncPluginState {
                safe_mode: true,
                plugins,
                slots: vec![valid_slot, bad_slot],
            },
        )?;
        assert_eq!(
            updated,
            MobileResponse::PluginStateUpdated {
                plugin_count: 1,
                valid_slot_count: 1,
                rejected_slot_count: 1,
                safe_mode: true,
            }
        );

        let MobileResponse::PluginState { snapshot } =
            send_roundtrip(handle, &MobileRequest::GetPluginState)?
        else {
            return Err("expected PluginState response".to_owned());
        };
        assert!(snapshot.safe_mode);
        assert_eq!(snapshot.plugins.len(), 1);
        assert_eq!(snapshot.slots.len(), 1);
        assert_eq!(snapshot.rejected_slot_count, 1);
        assert!(
            snapshot.slots[0]
                .lines
                .iter()
                .any(|l| l.contains("All checks green"))
        );

        let prompt = crate::PluginApprovalPrompt {
            plugin_id: "acme/status".to_owned(),
            bundle_cas_digest: "ab".repeat(32),
            license_spdx: "Apache-2.0".to_owned(),
            trust_rank: TrustRank::VerifiedArtifact,
            crl_state: PluginCrlState::UnboundLocal,
            publisher_age_summary: "180d".to_owned(),
            buckets: crate::PluginApprovalBuckets::default(),
        };
        let MobileResponse::PluginApprovalPlanned { plan: mobile_plan } = send_roundtrip(
            handle,
            &MobileRequest::PlanPluginApproval {
                prompt: prompt.clone(),
                surface: crate::SurfaceKind::Mobile,
                voice_origin: true,
            },
        )?
        else {
            return Err("expected PluginApprovalPlanned for mobile".to_owned());
        };
        assert!(mobile_plan.can_approve);
        assert!(mobile_plan.requires_biometric);
        assert!(mobile_plan.requires_non_voice_confirm);

        let MobileResponse::PluginApprovalPlanned { plan: tv_plan } = send_roundtrip(
            handle,
            &MobileRequest::PlanPluginApproval {
                prompt: prompt.clone(),
                surface: crate::SurfaceKind::TvKiosk,
                voice_origin: false,
            },
        )?
        else {
            return Err("expected PluginApprovalPlanned for TV".to_owned());
        };
        assert!(!tv_plan.can_approve);
        assert!(tv_plan.read_only_tv_chip.is_some());

        let mut empty_prompt = prompt;
        empty_prompt.plugin_id = "  ".to_owned();
        let bad_res = send_roundtrip(
            handle,
            &MobileRequest::PlanPluginApproval {
                prompt: empty_prompt,
                surface: crate::SurfaceKind::Mobile,
                voice_origin: false,
            },
        );
        assert!(bad_res.is_err());

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    #[test]
    fn ffi_mesh_banner_tracks_alerts_and_enforces_airgap_override() -> Result<(), String> {
        use srx_proto::{EgressTier, HoldReason, MeshTrustTier};

        let handle = srx_mobile_create();
        if handle == 0 {
            return Err("srx_mobile_create returned 0".to_owned());
        }

        let active = crate::MeshBannerState {
            enabled: true,
            paused_until_ns: None,
            hold_reason: None,
            peers: vec![crate::MeshPeerBadge {
                peer_short_id: "peer\x07\u{202E}01".to_owned(),
                trust_tier: MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("gpu\x1b[31m0".to_owned()),
            }],
        };

        let MobileResponse::MeshBannerUpdated {
            banner,
            badge_label,
            is_alert,
        } = send_roundtrip(
            handle,
            &MobileRequest::ApplyMeshBanner {
                banner: active.clone(),
                egress_tier: EgressTier::LanVpnMesh,
            },
        )?
        else {
            return Err("expected MeshBannerUpdated for active".to_owned());
        };
        assert_eq!(badge_label.as_deref(), Some("MESH:1P"));
        assert!(!is_alert);
        assert_eq!(banner.peers[0].peer_short_id, "peer01");
        assert_eq!(banner.peers[0].active_device.as_deref(), Some("gpu0"));

        let paused = crate::MeshBannerState {
            paused_until_ns: Some(42),
            ..active.clone()
        };
        let MobileResponse::MeshBannerUpdated {
            badge_label,
            is_alert,
            ..
        } = send_roundtrip(
            handle,
            &MobileRequest::ApplyMeshBanner {
                banner: paused,
                egress_tier: EgressTier::LanVpnMesh,
            },
        )?
        else {
            return Err("expected MeshBannerUpdated for paused".to_owned());
        };
        assert_eq!(badge_label.as_deref(), Some("MESH:PAUSED"));
        assert!(is_alert);

        let held = crate::MeshBannerState {
            hold_reason: Some(HoldReason::DonorPreempted),
            ..active.clone()
        };
        let MobileResponse::MeshBannerUpdated {
            badge_label,
            is_alert,
            ..
        } = send_roundtrip(
            handle,
            &MobileRequest::ApplyMeshBanner {
                banner: held,
                egress_tier: EgressTier::LanVpnMesh,
            },
        )?
        else {
            return Err("expected MeshBannerUpdated for held".to_owned());
        };
        assert_eq!(badge_label.as_deref(), Some("MESH:HOLD:DonorPreempted"));
        assert!(is_alert);

        let MobileResponse::MeshBannerUpdated {
            banner,
            badge_label,
            is_alert,
        } = send_roundtrip(
            handle,
            &MobileRequest::ApplyMeshBanner {
                banner: active,
                egress_tier: EgressTier::AirgapLocal,
            },
        )?
        else {
            return Err("expected MeshBannerUpdated for airgap".to_owned());
        };
        assert!(!banner.enabled);
        assert!(banner.peers.is_empty());
        assert_eq!(badge_label, None);
        assert!(!is_alert);

        let MobileResponse::MeshBannerUpdated {
            banner: fetched,
            badge_label: fetched_badge,
            is_alert: fetched_alert,
        } = send_roundtrip(handle, &MobileRequest::GetMeshBanner)?
        else {
            return Err("expected MeshBannerUpdated for get".to_owned());
        };
        assert!(!fetched.enabled);
        assert!(fetched.peers.is_empty());
        assert_eq!(fetched_badge, None);
        assert!(!fetched_alert);

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    #[test]
    #[allow(unsafe_code)]
    fn ffi_quota_pool_and_sync_batch_cursor_pagination_under_256kib() -> Result<(), String> {
        let poll_ev = |handle: u64| -> Result<Option<MobileEvent>, String> {
            let mut out_ptr: *mut u8 = ptr::null_mut();
            let mut out_len: usize = 0;
            // SAFETY: Valid stack output pointers passed to srx_mobile_poll_event.
            let rc = unsafe { srx_mobile_poll_event(handle, &mut out_ptr, &mut out_len) };
            if rc != SRX_MOBILE_OK {
                return Err(format!("srx_mobile_poll_event rc={rc}"));
            }
            if out_ptr.is_null() || out_len == 0 {
                return Ok(None);
            }
            // SAFETY: Non-null buffer returned by srx_mobile_poll_event with length out_len.
            let slice = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };
            let ev: MobileEvent = postcard::from_bytes(slice).map_err(|e| e.to_string())?;
            // SAFETY: Free buffer allocated by srx_mobile_poll_event exactly once.
            unsafe { srx_mobile_free_buf(out_ptr, out_len) };
            Ok(Some(ev))
        };

        let handle = srx_mobile_create();
        assert_ne!(handle, 0);

        for rev in 1..=20u64 {
            let snap = crate::MobileQuotaPoolSnapshot {
                quota_revision: rev,
                active_provider: Some("openai".to_owned()),
                active_account_fp: Some("a1b2c3d4e5f6".to_owned()),
                quarantined_accounts: u32::from(rev == 20),
                draining_accounts: 1,
                windows: vec![crate::MobileQuotaWindowDto {
                    account_fp: "a1b2c3d4e5f6".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "work\u{202E}seat".to_owned(),
                    window_kind: "rolling_5h".to_owned(),
                    billing_class: "quota_pack".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    source: "official_header".to_owned(),
                    draining: true,
                    limit_requests: Some(100),
                    remaining_requests: Some(100 - rev),
                    limit_tokens: Some(100_000),
                    remaining_tokens: Some(90_000),
                    reset_at_ns: None,
                    staleness_ms: 15,
                    updated_ns: rev as i64 * 1000,
                }],
                accounts: vec![crate::MobileAccountPoolRow {
                    account_fp: "a1b2c3d4e5f6".to_owned(),
                    provider: "openai".to_owned(),
                    handle_label: "workseat".to_owned(),
                    trust_ring: "org_zdr".to_owned(),
                    status: if rev == 20 { "quarantined" } else { "active" }.to_owned(),
                    draining: true,
                    consecutive_faults: if rev == 20 { 3 } else { 0 },
                    token_epoch: rev,
                }],
            };
            let resp = send_roundtrip(handle, &MobileRequest::SyncQuotaPool { snapshot: snap })?;
            assert_eq!(
                resp,
                MobileResponse::QuotaPoolUpdated {
                    revision: rev,
                    account_count: 1,
                    draining_count: 1,
                    quarantined_count: usize::from(rev == 20),
                }
            );
        }

        let ev = poll_ev(handle)?;
        assert!(matches!(
            ev,
            Some(MobileEvent::QuotaRevisionChanged {
                alert_active: true,
                ..
            })
        ));

        let MobileResponse::QuotaPoolState { snapshot } =
            send_roundtrip(handle, &MobileRequest::GetQuotaPool)?
        else {
            return Err("expected QuotaPoolState".to_owned());
        };
        assert_eq!(snapshot.quota_revision, 20);
        assert!(!snapshot.windows[0].handle_label.contains('\u{202E}'));

        let mut cursor = 0u64;
        let mut total_items = 0usize;
        loop {
            let resp = send_roundtrip(
                handle,
                &MobileRequest::PollSyncBatch {
                    cursor,
                    max_bytes: 512,
                },
            )?;
            let byte_len = postcard::to_allocvec(&resp)
                .map_err(|e| e.to_string())?
                .len();
            assert!(byte_len < crate::MAX_MOBILE_SYNC_BATCH_BYTES);
            let MobileResponse::SyncBatch { page } = resp else {
                return Err("expected SyncBatch".to_owned());
            };
            total_items += page.items.len();
            match page.next_cursor {
                Some(next) if next > cursor => cursor = next,
                Some(_) => return Err("pagination cursor did not advance".to_owned()),
                None => break,
            }
        }
        assert_eq!(total_items, 20);

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    #[test]
    fn ffi_hardens_approval_payload_tv_kiosk_quota_rollback_and_sync_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let handle = srx_mobile_create();
        assert_ne!(handle, 0);

        // 1. BuildApprovalPayload rejects delimiter injection, empty, whitespace, BiDi, and oversize fields.
        for bad in [
            "ap|1".to_owned(),
            String::new(),
            "ap 1".to_owned(),
            "ap\u{202E}1".to_owned(),
            "a".repeat(MAX_APPROVAL_FIELD_BYTES + 1),
        ] {
            assert!(
                call_frame(
                    handle,
                    &MobileRequest::BuildApprovalPayload {
                        approval_id: bad.clone(),
                        allow: true,
                        device_id: "dev-1".to_owned(),
                        nonce: "n-1".to_owned(),
                    },
                )
                .is_err(),
                "expected rejection for approval_id={bad:?}"
            );
        }
        let ok_payload = call_frame(
            handle,
            &MobileRequest::BuildApprovalPayload {
                approval_id: "ap-1".to_owned(),
                allow: true,
                device_id: "dev-1".to_owned(),
                nonce: "n-1".to_owned(),
            },
        )
        .map_err(|c| format!("valid approval payload failed: {c}"))?;
        assert!(matches!(
            ok_payload,
            MobileResponse::CanonicalApprovalPayload { ref bytes_to_sign }
                if bytes_to_sign == b"srx-approve-v1|ap-1|true|dev-1|n-1"
        ));

        // 2. SyncQuotaPool clamps counts, timestamps, remaining > limit, redacts secrets, and blocks rollback.
        let snap10 = crate::MobileQuotaPoolSnapshot {
            quota_revision: 10,
            active_provider: Some("openai ghp_1234567890abcdefghijklmnop".to_owned()),
            active_account_fp: Some("deadbeef".to_owned()),
            quarantined_accounts: 999_999,
            draining_accounts: 999_999,
            windows: vec![crate::MobileQuotaWindowDto {
                account_fp: "deadbeef".to_owned(),
                provider: "openai".to_owned(),
                handle_label: "lbl ghp_1234567890abcdefghijklmnop".to_owned(),
                window_kind: "rolling_5h".to_owned(),
                billing_class: "quota_pack".to_owned(),
                trust_ring: "org_zdr".to_owned(),
                source: "official_header".to_owned(),
                draining: false,
                limit_requests: Some(10),
                remaining_requests: Some(99),
                limit_tokens: Some(100),
                remaining_tokens: Some(500),
                reset_at_ns: Some(-42),
                staleness_ms: 5,
                updated_ns: -10,
            }],
            accounts: Vec::new(),
        };
        let upd = call_frame(handle, &MobileRequest::SyncQuotaPool { snapshot: snap10 })
            .map_err(|c| format!("sync rev 10 failed: {c}"))?;
        assert_eq!(
            upd,
            MobileResponse::QuotaPoolUpdated {
                revision: 10,
                account_count: 0,
                draining_count: MAX_QUOTA_SUMMARY_ACCOUNTS as usize,
                quarantined_count: MAX_QUOTA_SUMMARY_ACCOUNTS as usize,
            }
        );

        let MobileResponse::QuotaPoolState { snapshot: stored } =
            call_frame(handle, &MobileRequest::GetQuotaPool)
                .map_err(|c| format!("get quota failed: {c}"))?
        else {
            return Err("expected QuotaPoolState".into());
        };
        assert!(
            !stored
                .active_provider
                .as_deref()
                .unwrap_or("")
                .contains("ghp_1234567890")
        );
        assert!(!stored.windows[0].handle_label.contains("ghp_1234567890"));
        assert_eq!(stored.windows[0].remaining_requests, Some(10));
        assert_eq!(stored.windows[0].remaining_tokens, Some(100));
        assert_eq!(stored.windows[0].reset_at_ns, Some(0));
        assert_eq!(stored.windows[0].updated_ns, 0);

        // Stale rollback (rev 9 < 10) must fail without overwriting stored revision 10.
        let mut stale = stored.clone();
        stale.quota_revision = 9;
        assert!(call_frame(handle, &MobileRequest::SyncQuotaPool { snapshot: stale }).is_err());
        let MobileResponse::QuotaPoolState { snapshot: after } =
            call_frame(handle, &MobileRequest::GetQuotaPool)
                .map_err(|c| format!("get quota after rollback failed: {c}"))?
        else {
            return Err("expected QuotaPoolState".into());
        };
        assert_eq!(after.quota_revision, 10);

        // Same-revision refresh (rev 10 == 10) remains allowed.
        assert!(call_frame(handle, &MobileRequest::SyncQuotaPool { snapshot: stored }).is_ok());

        // 3. TvKiosk surface rejects all mutating FFI requests while keeping read-only queries allowed.
        assert!(
            call_frame(
                handle,
                &MobileRequest::SurfaceInfo {
                    surface: crate::SurfaceKind::TvKiosk,
                },
            )
            .is_ok()
        );
        assert!(call_frame(handle, &MobileRequest::Ping).is_ok());
        assert!(call_frame(handle, &MobileRequest::GetQuotaPool).is_ok());
        assert!(
            call_frame(
                handle,
                &MobileRequest::PollSyncBatch {
                    cursor: 0,
                    max_bytes: 512,
                },
            )
            .is_ok()
        );
        assert!(
            call_frame(
                handle,
                &MobileRequest::BuildApprovalPayload {
                    approval_id: "ap-2".to_owned(),
                    allow: true,
                    device_id: "dev-1".to_owned(),
                    nonce: "n-2".to_owned(),
                },
            )
            .is_err()
        );
        assert!(
            call_frame(
                handle,
                &MobileRequest::TerminalKeyInput {
                    utf8: "ls".to_owned(),
                    ctrl: false,
                    alt: false,
                    meta: false,
                },
            )
            .is_err()
        );
        assert!(call_frame(handle, &MobileRequest::ToggleModifier { modifier: 0 }).is_err());
        assert!(
            call_frame(
                handle,
                &MobileRequest::QueueOfflineDraft {
                    idempotency_key: srx_proto::IdempotencyKey([1u8; 16]),
                    body: "draft".to_owned(),
                    requires_approval: false,
                },
            )
            .is_err()
        );
        assert!(
            call_frame(
                handle,
                &MobileRequest::PresentApprovalCard {
                    card: MobileApprovalCard {
                        request_id: [2u8; 16],
                        scope_summary: "Approve test".to_owned(),
                        impacted_files: 1,
                        impacted_symbols: 1,
                        prompt_options: vec!["Approve".to_owned(), "Deny".to_owned()],
                        risk_badge: "Low".to_owned(),
                        reversible: true,
                    },
                },
            )
            .is_err()
        );

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    #[test]
    fn sse_ingest_enforces_tv_kiosk_control_bounds_coalescing_and_redaction()
    -> Result<(), MobileError> {
        let handle = srx_mobile_create();
        assert_ne!(handle, 0);

        // 1. Control lane deduplicates ApprovalReady and bounds total queued control events.
        {
            let mut map = registry()
                .lock()
                .map_err(|_| MobileError::Codec("registry lock poisoned".to_owned()))?;
            let sess = map
                .get_mut(&handle)
                .ok_or_else(|| MobileError::Codec("missing test session".to_owned()))?;
            let rid = [0xAA; 16];
            sess.push_event(MobileEvent::ApprovalReady { request_id: rid });
            sess.push_event(MobileEvent::ApprovalReady { request_id: rid });
            assert_eq!(sess.control_events.len(), 1);
            for rev in 0..(MAX_PENDING_EVENTS as u64 + 25) {
                sess.push_event(MobileEvent::QuotaRevisionChanged {
                    revision: rev,
                    alert_active: true,
                });
            }
            assert_eq!(sess.control_events.len(), MAX_PENDING_EVENTS);
            assert!(
                sess.control_events.iter().any(
                    |ev| matches!(ev, MobileEvent::ApprovalReady { request_id } if *request_id == rid)
                ),
                "ApprovalReady must survive non-approval control flood"
            );
            sess.control_events.clear();
        }

        // 2. TvKiosk suppresses ApprovalReady on IngestSseChunk.
        call_frame(
            handle,
            &MobileRequest::SurfaceInfo {
                surface: crate::SurfaceKind::TvKiosk,
            },
        )
        .map_err(|rc| MobileError::Codec(format!("surface info failed: {rc}")))?;
        let _ = call_frame(
            handle,
            &MobileRequest::IngestSseChunk {
                chunk: b"id: 1\nevent: approval\ndata: {\"id\":\"k1\"}\n\n".to_vec(),
            },
        )
        .map_err(|rc| MobileError::Codec(format!("ingest approval failed: {rc}")))?;
        {
            let mut map = registry()
                .lock()
                .map_err(|_| MobileError::Codec("registry lock poisoned".to_owned()))?;
            let sess = map
                .get_mut(&handle)
                .ok_or_else(|| MobileError::Codec("missing test session".to_owned()))?;
            assert!(sess.control_events.is_empty());
        }

        // 3. SessionDeltaBatch coalesces by JSON session_id and redacts secrets in ops_json.
        let sid_hex = "0102030405060708090a0b0c0d0e0f10";
        let expected_sid: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let c1 = format!(
            "id: 2\nevent: chat.node\ndata: {{\"session_id\":\"{sid_hex}\",\"msg\":\"first\"}}\n\n"
        );
        let c2 = format!(
            "id: 3\nevent: chat.node\ndata: {{\"session_id\":\"{sid_hex}\",\"msg\":\"tok=ghp_1234567890abcdef1234\"}}\n\n"
        );
        let _ = call_frame(
            handle,
            &MobileRequest::IngestSseChunk {
                chunk: c1.into_bytes(),
            },
        )
        .map_err(|rc| MobileError::Codec(format!("ingest c1 failed: {rc}")))?;
        let _ = call_frame(
            handle,
            &MobileRequest::IngestSseChunk {
                chunk: c2.into_bytes(),
            },
        )
        .map_err(|rc| MobileError::Codec(format!("ingest c2 failed: {rc}")))?;
        {
            let mut map = registry()
                .lock()
                .map_err(|_| MobileError::Codec("registry lock poisoned".to_owned()))?;
            let sess = map
                .get_mut(&handle)
                .ok_or_else(|| MobileError::Codec("missing test session".to_owned()))?;
            assert_eq!(sess.delta_events.len(), 1);
            match sess.pop_event() {
                Some(MobileEvent::SessionDeltaBatch {
                    session_id,
                    seq,
                    ops_json,
                }) => {
                    assert_eq!(session_id, expected_sid);
                    assert_eq!(seq, 3);
                    let text = String::from_utf8_lossy(&ops_json);
                    assert!(!text.contains("ghp_1234567890abcdef1234"));
                }
                other => return Err(MobileError::Codec(format!("unexpected event: {other:?}"))),
            }
        }

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    #[test]
    #[allow(unsafe_code)]
    fn stage4_shell_telemetry_roundtrip_and_tv_kiosk_reads() -> Result<(), String> {
        let poll_ev = |handle: u64| -> Result<Option<MobileEvent>, String> {
            let mut out_ptr: *mut u8 = ptr::null_mut();
            let mut out_len: usize = 0;
            // SAFETY: Valid stack output pointers passed to srx_mobile_poll_event.
            let rc = unsafe { srx_mobile_poll_event(handle, &mut out_ptr, &mut out_len) };
            if rc != SRX_MOBILE_OK {
                return Err(format!("srx_mobile_poll_event rc={rc}"));
            }
            if out_ptr.is_null() || out_len == 0 {
                return Ok(None);
            }
            // SAFETY: Non-null buffer returned by srx_mobile_poll_event with length out_len.
            let slice = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };
            let ev: MobileEvent = postcard::from_bytes(slice).map_err(|e| e.to_string())?;
            // SAFETY: Free buffer allocated by srx_mobile_poll_event exactly once.
            unsafe { srx_mobile_free_buf(out_ptr, out_len) };
            Ok(Some(ev))
        };

        let handle = srx_mobile_create();
        send_roundtrip(
            handle,
            &MobileRequest::SurfaceInfo {
                surface: crate::SurfaceKind::TvKiosk,
            },
        )?;

        let MobileResponse::WorkerHealthState { health: initial } =
            send_roundtrip(handle, &MobileRequest::GetWorkerHealth)?
        else {
            return Err("expected WorkerHealthState".to_owned());
        };
        assert_eq!(initial.state, "Dormant");

        let summary = crate::MobileBgTasksSummary {
            active_count: 3,
            failed_count: 1,
            entries: vec![crate::MobileBgTaskEntry {
                id: "bg-1\nctrl".to_owned(),
                kind: "Task".to_owned(),
                label: "build".to_owned(),
                state: "Running".to_owned(),
                failed: false,
            }],
            truncated: false,
        };
        let MobileResponse::BgTasksSummaryState { summary: stored } =
            send_roundtrip(handle, &MobileRequest::SyncBgTasksSummary { summary })?
        else {
            return Err("expected BgTasksSummaryState".to_owned());
        };
        assert_eq!(stored.active_count, 3);
        assert_eq!(stored.entries[0].id, "bg-1ctrl");

        let MobileResponse::MediaMetaState { meta: Some(media) } = send_roundtrip(
            handle,
            &MobileRequest::SyncMediaMeta {
                meta: crate::MobileMediaMeta {
                    rel_path: "img/demo.png".to_owned(),
                    mime_type: "image/png".to_owned(),
                    size_bytes: 2048,
                    inline_preview_allowed: true,
                    os_handoff_required: false,
                },
            },
        )?
        else {
            return Err("expected MediaMetaState".to_owned());
        };
        assert_eq!(media.rel_path, "img/demo.png");

        let MobileResponse::WorkerHealthState { health: updated } = send_roundtrip(
            handle,
            &MobileRequest::SyncWorkerHealth {
                health: crate::MobileWorkerHealth {
                    state: "Ready".to_owned(),
                    pid: Some(42),
                    crash_trips: 0,
                    pss_kib: 1024,
                    available_in_build: true,
                },
            },
        )?
        else {
            return Err("expected WorkerHealthState".to_owned());
        };
        assert_eq!(updated.state, "Ready");
        assert!(matches!(
            poll_ev(handle)?,
            Some(MobileEvent::BgTasksUpdated {
                active_count: 3,
                failed_count: 1
            })
        ));
        assert!(matches!(
            poll_ev(handle)?,
            Some(MobileEvent::WorkerHealthChanged {
                ref state,
                crash_trips: 0
            }) if state == "Ready"
        ));

        let MobileResponse::BgTasksSummaryState { summary: read_bg } =
            send_roundtrip(handle, &MobileRequest::GetBgTasksSummary)?
        else {
            return Err("expected BgTasksSummaryState".to_owned());
        };
        assert_eq!(read_bg.active_count, 3);
        let MobileResponse::MediaMetaState { meta: Some(read_m) } =
            send_roundtrip(handle, &MobileRequest::GetMediaMeta)?
        else {
            return Err("expected MediaMetaState".to_owned());
        };
        assert_eq!(read_m.mime_type, "image/png");

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    #[test]
    fn is_control_event_routes_every_variant_explicitly() {
        assert!(is_control_event(&MobileEvent::LifecycleChanged {
            phase: LifecyclePhase::Foreground,
        }));
        assert!(is_control_event(&MobileEvent::ApprovalReady {
            request_id: [1u8; 16],
        }));
        assert!(is_control_event(&MobileEvent::NetworkResetRequired));
        assert!(is_control_event(&MobileEvent::SuspendedCleanly));
        assert!(is_control_event(&MobileEvent::QuotaRevisionChanged {
            revision: 1,
            alert_active: true,
        }));
        assert!(!is_control_event(&MobileEvent::QuotaRevisionChanged {
            revision: 1,
            alert_active: false,
        }));
        assert!(!is_control_event(&MobileEvent::OutlinerUpdated {
            response: srx_kit::OutlinerFrameResponse {
                graph_rev: 1,
                active_slug: None,
                rel_path: None,
                blocks_rendered: 0,
                backlink_count: 0,
                neighbor_count: 0,
                diagnostic: None,
            },
        }));
        assert!(!is_control_event(&MobileEvent::SessionDeltaBatch {
            session_id: [2u8; 16],
            seq: 1,
            ops_json: Vec::new(),
        }));
        assert!(!is_control_event(&MobileEvent::TerminalGridPatch {
            session_id: [3u8; 16],
            rows: Vec::new(),
        }));
        assert!(!is_control_event(&MobileEvent::BgTasksUpdated {
            active_count: 0,
            failed_count: 0,
        }));
        assert!(!is_control_event(&MobileEvent::WorkerHealthChanged {
            state: "Ready".to_owned(),
            crash_trips: 0,
        }));
        assert!(!is_control_event(&MobileEvent::EditorViewportUpdated {
            diff: crate::frames::EditorViewportDiff {
                doc_id: "doc-1".to_owned(),
                rev: 1,
                first_line: 0,
                lines: Vec::new(),
            },
        }));
    }

    #[test]
    fn ffi_sse_v2_quota_updated_emits_deduped_event_and_allows_sync_quota_pool()
    -> Result<(), String> {
        let mut session = MobileSession::new();
        let _ = ingest_sse_chunk_into_session(
            &mut session,
            b"id: 1\nevent: quota.updated\ndata: {\"quota_revision\":5}\n\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            session.pop_event(),
            Some(MobileEvent::QuotaRevisionChanged {
                revision: 5,
                alert_active: false,
            })
        );

        let _ = ingest_sse_chunk_into_session(
            &mut session,
            b"id: 2\nevent: quota.updated\ndata: {\"quota_revision\":5}\n\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(session.pop_event(), None);

        let handle = srx_mobile_create();
        let _ = send_roundtrip(
            handle,
            &MobileRequest::IngestSseChunk {
                chunk: b"id: 1\nevent: quota.updated\ndata: {\"quota_revision\":5}\n\n".to_vec(),
            },
        )?;
        let resp = send_roundtrip(
            handle,
            &MobileRequest::SyncQuotaPool {
                snapshot: crate::MobileQuotaPoolSnapshot {
                    quota_revision: 5,
                    ..crate::MobileQuotaPoolSnapshot::default()
                },
            },
        )?;
        assert!(matches!(
            resp,
            MobileResponse::QuotaPoolUpdated { revision: 5, .. }
        ));
        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);

        let _ = ingest_sse_chunk_into_session(
            &mut session,
            b"id: 3\nevent: quota\ndata: {\"quota_revision\":6,\"quarantined_accounts\":1}\n\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            session.pop_event(),
            Some(MobileEvent::QuotaRevisionChanged {
                revision: 6,
                alert_active: true,
            })
        );
        Ok(())
    }

    #[test]
    fn outliner_frame_stateful_ops_replay_drain_and_tv_kiosk_rejection() -> Result<(), String> {
        let handle = srx_mobile_create();

        let open_resp = send_roundtrip(
            handle,
            &MobileRequest::OutlinerFrame {
                frame: srx_kit::OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: srx_kit::OutlinerFrameAction::OpenJournal,
                    target: Some("journals/2026_12_28.md".to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
            },
        )?;
        assert!(matches!(
            open_resp,
            MobileResponse::OutlinerFrameReply { ref response }
                if response.blocks_rendered == 0 && response.graph_rev == 0
        ));

        let append_resp = send_roundtrip(
            handle,
            &MobileRequest::OutlinerFrame {
                frame: srx_kit::OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: srx_kit::OutlinerFrameAction::AppendBlock,
                    target: Some("journals/2026_12_28.md".to_owned()),
                    query_expr: Some("Review [[arch]] spec".to_owned()),
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
            },
        )?;
        assert!(matches!(
            append_resp,
            MobileResponse::OutlinerFrameReply { ref response }
                if response.blocks_rendered == 1 && response.graph_rev == 1
        ));

        let patch_resp = send_roundtrip(
            handle,
            &MobileRequest::OutlinerFrame {
                frame: srx_kit::OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: srx_kit::OutlinerFrameAction::PatchBlock,
                    target: Some("journals/2026_12_28.md".to_owned()),
                    query_expr: Some("0:Updated [[arch]] plan".to_owned()),
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
            },
        )?;
        assert!(matches!(
            patch_resp,
            MobileResponse::OutlinerFrameReply { ref response }
                if response.blocks_rendered == 1 && response.graph_rev == 2
        ));

        let bl_resp = send_roundtrip(
            handle,
            &MobileRequest::OutlinerFrame {
                frame: srx_kit::OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: srx_kit::OutlinerFrameAction::Backlinks,
                    target: Some("pages/arch.md".to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
            },
        )?;
        assert!(matches!(
            bl_resp,
            MobileResponse::OutlinerFrameReply { ref response }
                if response.backlink_count == 1
        ));

        let nb_resp = send_roundtrip(
            handle,
            &MobileRequest::OutlinerFrame {
                frame: srx_kit::OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: srx_kit::OutlinerFrameAction::Neighbors,
                    target: Some("pages/arch.md".to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
            },
        )?;
        assert!(matches!(
            nb_resp,
            MobileResponse::OutlinerFrameReply { ref response }
                if response.neighbor_count == 1
        ));

        let q_resp = send_roundtrip(
            handle,
            &MobileRequest::OutlinerFrame {
                frame: srx_kit::OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: srx_kit::OutlinerFrameAction::Query,
                    target: None,
                    query_expr: Some("Updated".to_owned()),
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
            },
        )?;
        assert!(matches!(
            q_resp,
            MobileResponse::OutlinerFrameReply { ref response }
                if response.blocks_rendered == 1
        ));

        // Secret on AppendBlock is rejected.
        let secret_err = call_frame(
            handle,
            &MobileRequest::OutlinerFrame {
                frame: srx_kit::OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: srx_kit::OutlinerFrameAction::AppendBlock,
                    target: Some("journals/2026_12_28.md".to_owned()),
                    query_expr: Some("ghp_1234567890abcdef1234567890abcdef1234".to_owned()),
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
            },
        );
        assert!(secret_err.is_err());

        // Offline outliner drafts: non-approval applies on replay, approval-required does not.
        let _ = send_roundtrip(
            handle,
            &MobileRequest::QueueOfflineOutlinerDraft {
                idempotency_key: srx_proto::IdempotencyKey([0x21; 16]),
                body: "Auto replayed note".to_owned(),
                requires_approval: false,
                target_vault_id: Some([0x33; 32]),
                target_rel_path: Some("journals/2026_12_28.md".to_owned()),
                capture_utc_date: Some("2026-12-28".to_owned()),
            },
        )?;
        let _ = send_roundtrip(
            handle,
            &MobileRequest::QueueOfflineOutlinerDraft {
                idempotency_key: srx_proto::IdempotencyKey([0x22; 16]),
                body: "Needs human approval".to_owned(),
                requires_approval: true,
                target_vault_id: Some([0x33; 32]),
                target_rel_path: Some("journals/2026_12_28.md".to_owned()),
                capture_utc_date: Some("2026-12-28".to_owned()),
            },
        )?;
        let replay1 = send_roundtrip(handle, &MobileRequest::ReplayOfflineDrafts)?;
        assert!(matches!(
            replay1,
            MobileResponse::OfflineDraftCount { count: 2 }
        ));
        let replay2 = send_roundtrip(handle, &MobileRequest::ReplayOfflineDrafts)?;
        assert!(matches!(
            replay2,
            MobileResponse::OfflineDraftCount { count: 0 }
        ));
        let after_replay = send_roundtrip(
            handle,
            &MobileRequest::OutlinerFrame {
                frame: srx_kit::OutlinerFrameRequest {
                    vault_root: "/vault".to_owned(),
                    action: srx_kit::OutlinerFrameAction::OpenJournal,
                    target: Some("journals/2026_12_28.md".to_owned()),
                    query_expr: None,
                    include_unlinked: false,
                    depth: 1,
                    limit: 16,
                },
            },
        )?;
        assert!(matches!(
            after_replay,
            MobileResponse::OutlinerFrameReply { ref response }
                if response.blocks_rendered == 2
        ));

        // TvKiosk rejects AppendBlock, PatchBlock, and ReplayOfflineDrafts.
        let _ = send_roundtrip(
            handle,
            &MobileRequest::SurfaceInfo {
                surface: crate::SurfaceKind::TvKiosk,
            },
        )?;
        assert!(
            call_frame(
                handle,
                &MobileRequest::OutlinerFrame {
                    frame: srx_kit::OutlinerFrameRequest {
                        vault_root: "/vault".to_owned(),
                        action: srx_kit::OutlinerFrameAction::AppendBlock,
                        target: Some("journals/2026_12_28.md".to_owned()),
                        query_expr: Some("blocked".to_owned()),
                        include_unlinked: false,
                        depth: 1,
                        limit: 16,
                    },
                },
            )
            .is_err()
        );
        assert!(
            call_frame(
                handle,
                &MobileRequest::OutlinerFrame {
                    frame: srx_kit::OutlinerFrameRequest {
                        vault_root: "/vault".to_owned(),
                        action: srx_kit::OutlinerFrameAction::PatchBlock,
                        target: Some("journals/2026_12_28.md".to_owned()),
                        query_expr: Some("0:blocked".to_owned()),
                        include_unlinked: false,
                        depth: 1,
                        limit: 16,
                    },
                },
            )
            .is_err()
        );
        assert!(call_frame(handle, &MobileRequest::ReplayOfflineDrafts).is_err());

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    #[test]
    fn roam_frame_validates_opcode_json_and_structured_tv_kiosk_guards() -> Result<(), String> {
        use srx_proto::rpc_kind;
        let handle = srx_mobile_create();

        // Non-Roam opcode and invalid JSON fail closed.
        assert!(
            call_frame(
                handle,
                &MobileRequest::RoamFrame {
                    op: 0x0001,
                    payload_json: br#"{}"#.to_vec(),
                },
            )
            .is_err()
        );
        assert!(
            call_frame(
                handle,
                &MobileRequest::RoamFrame {
                    op: rpc_kind::CMD_ROAM_PLACE_LIST,
                    payload_json: b"not json".to_vec(),
                },
            )
            .is_err()
        );

        // Structured `"is_tv_kiosk": false` must NOT trigger the old substring false positive.
        assert!(
            send_roundtrip(
                handle,
                &MobileRequest::RoamFrame {
                    op: rpc_kind::CMD_ROAM_INBOX_RESPOND,
                    payload_json:
                        br#"{"is_tv_kiosk":false,"request_id":"r1","decision":"submitted"}"#
                            .to_vec(),
                },
            )
            .is_ok()
        );

        // TV kiosk allows only read-only Roam ops and forbids invites + all mutations.
        let _ = send_roundtrip(
            handle,
            &MobileRequest::SurfaceInfo {
                surface: crate::SurfaceKind::TvKiosk,
            },
        )?;
        for (op, body) in [
            (rpc_kind::CMD_ROAM_PLACE_LIST, br#"{}"#.as_slice()),
            (
                rpc_kind::CMD_ROAM_CANVAS_OP,
                br#"{"action":"list"}"#.as_slice(),
            ),
            (
                rpc_kind::CMD_ROAM_PRESENCE_SYNC,
                br#"{"session_id":"s1","member":null}"#.as_slice(),
            ),
        ] {
            assert!(
                send_roundtrip(
                    handle,
                    &MobileRequest::RoamFrame {
                        op,
                        payload_json: body.to_vec(),
                    },
                )
                .is_ok(),
                "expected kiosk read-only allow for op={op:#x}"
            );
        }
        for (op, body) in [
            (rpc_kind::CMD_ROAM_INVITE_LIST, br#"{}"#.as_slice()),
            (
                rpc_kind::CMD_ROAM_INBOX_RESPOND,
                br#"{"is_tv_kiosk":false}"#.as_slice(),
            ),
            (
                rpc_kind::CMD_ROAM_CANVAS_OP,
                br#"{"action":"append"}"#.as_slice(),
            ),
            (
                rpc_kind::CMD_ROAM_PRESENCE_SYNC,
                br#"{"session_id":"s1","member":{"principal_id":"u1"}}"#.as_slice(),
            ),
            (
                rpc_kind::CMD_ROAM_PLUGIN_TOGGLE,
                br#"{"name":"srx.canvas","enabled":false}"#.as_slice(),
            ),
        ] {
            assert!(
                call_frame(
                    handle,
                    &MobileRequest::RoamFrame {
                        op,
                        payload_json: body.to_vec(),
                    },
                )
                .is_err(),
                "expected kiosk reject for op={op:#x}"
            );
        }

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }

    #[test]
    fn host_discovery_sync_enforces_monotonic_epoch_caps_scrub_and_kiosk_deny()
    -> Result<(), Box<dyn std::error::Error>> {
        let handle = srx_mobile_create();
        assert_ne!(handle, 0);

        let mut accounts = Vec::new();
        for i in 0..70 {
            accounts.push(crate::MobileHostDiscoveryAccountDto {
                account_fp: format!("fp-{i}"),
                provider: "anthropic".to_owned(),
                handle_label: format!("lbl-sk-ant-api03-1234567890abcdef1234567890-{i}"),
                observed: "ActiveLocal".to_owned(),
                verdict: "Allowed".to_owned(),
                usage_source: "none".to_owned(),
            });
        }
        let snap = crate::MobileHostDiscoverySnapshot {
            discovery_epoch: 5,
            probe_stage: "FullReady".to_owned(),
            path_entry_count: 200,
            ssh_key_count: 80,
            proxy_hint_count: 32,
            git_identity_present: true,
            accounts,
        };
        let resp = send_roundtrip(handle, &MobileRequest::SyncHostDiscovery { snapshot: snap })?;
        assert_eq!(
            resp,
            MobileResponse::HostDiscoveryUpdated {
                discovery_epoch: 5,
                account_count: 64,
            }
        );

        let mut ev_ptr: *mut u8 = ptr::null_mut();
        let mut ev_len: usize = 0;
        // SAFETY: Output pointers are valid, aligned, writable, and distinct.
        #[allow(unsafe_code)]
        let rc = unsafe { srx_mobile_poll_event(handle, &mut ev_ptr, &mut ev_len) };
        assert_eq!(rc, SRX_MOBILE_OK);
        assert!(!ev_ptr.is_null());
        // SAFETY: Buffer came from `srx_mobile_poll_event` and is freed once.
        #[allow(unsafe_code)]
        let ev: MobileEvent = unsafe {
            let slice = std::slice::from_raw_parts(ev_ptr, ev_len);
            let parsed = postcard::from_bytes(slice)?;
            srx_mobile_free_buf(ev_ptr, ev_len);
            parsed
        };
        assert_eq!(
            ev,
            MobileEvent::HostDiscoveryEpochChanged {
                discovery_epoch: 5,
                account_count: 64,
            }
        );
        assert!(!is_control_event(&ev));

        let MobileResponse::HostDiscoveryState { snapshot: stored } =
            send_roundtrip(handle, &MobileRequest::GetHostDiscovery)?
        else {
            return Err("expected HostDiscoveryState".into());
        };
        assert_eq!(stored.discovery_epoch, 5);
        assert_eq!(stored.accounts.len(), 64);
        assert_eq!(stored.path_entry_count, 128);
        assert_eq!(stored.ssh_key_count, 64);
        assert_eq!(stored.proxy_hint_count, 16);
        assert!(
            !stored.accounts[0]
                .handle_label
                .contains("sk-ant-api03-1234567890")
        );

        let stale = crate::MobileHostDiscoverySnapshot {
            discovery_epoch: 4,
            ..crate::MobileHostDiscoverySnapshot::default()
        };
        assert!(
            call_frame(
                handle,
                &MobileRequest::SyncHostDiscovery { snapshot: stale }
            )
            .is_err()
        );

        send_roundtrip(
            handle,
            &MobileRequest::SurfaceInfo {
                surface: crate::SurfaceKind::TvKiosk,
            },
        )?;
        assert!(call_frame(handle, &MobileRequest::GetHostDiscovery).is_err());
        assert!(
            call_frame(
                handle,
                &MobileRequest::SyncHostDiscovery {
                    snapshot: crate::MobileHostDiscoverySnapshot {
                        discovery_epoch: 6,
                        ..crate::MobileHostDiscoverySnapshot::default()
                    },
                },
            )
            .is_err()
        );

        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
        Ok(())
    }
}
