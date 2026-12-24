//! Frozen 8-symbol pure `extern "C"` C-ABI for `libsrx_mobile.{a,so}` (`VER-SURF-45, 46`).

use crate::{
    ApprovalVerifier, LifecyclePhase, MobileError, MobileEvent, MobileRequest, MobileResponse,
    OfflineDraftQueue, ProtoVersion, SRX_MOBILE_ABI_VERSION,
};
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
const MAX_LAST_ERROR_BYTES: usize = 512;

const MAX_APPROVAL_FIELD_BYTES: usize = 256;

fn validate_approval_payload_field(field: &str, value: &str) -> Result<(), MobileError> {
    if value.trim().is_empty() || value.len() > MAX_APPROVAL_FIELD_BYTES {
        return Err(MobileError::Codec(format!(
            "{field} must be 1..={MAX_APPROVAL_FIELD_BYTES} bytes"
        )));
    }
    if value.contains('|')
        || value
            .chars()
            .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
    {
        return Err(MobileError::Codec(format!(
            "{field} must not contain '|', control, or invisible characters"
        )));
    }
    Ok(())
}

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

fn push_event_bounded(events: &mut VecDeque<MobileEvent>, ev: MobileEvent) {
    if events.len() >= MAX_PENDING_EVENTS {
        let _ = events.pop_front();
    }
    events.push_back(ev);
}

struct MobileSession {
    drafts: OfflineDraftQueue,
    terminal: crate::PredictiveTerminalState,
    push_decryptor: crate::PushBoxDecryptor,
    marketplace: crate::MobileMarketplaceCatalog,
    editor_frames: crate::frames::MobileEditorFrameState,
    plugins: crate::MobilePluginState,
    posture: crate::MobilePostureState,
    events: VecDeque<MobileEvent>,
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
            plugins: crate::MobilePluginState::default(),
            posture: crate::MobilePostureState::default(),
            events: VecDeque::new(),
            last_error: None,
            lifecycle: LifecyclePhase::Foreground,
        }
    }

    fn set_last_error(&mut self, next: Option<String>) {
        if let Some(ref mut err) = self.last_error {
            err.zeroize();
        }
        self.last_error = next.map(sanitize_last_error);
    }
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
                if session.lifecycle == LifecyclePhase::SuspendNow {
                    Err(MobileError::Codec(
                        "cannot present approval card while suspended".to_owned(),
                    ))
                } else {
                    ApprovalVerifier::validate_card(&card).map(|()| {
                        push_event_bounded(
                            &mut session.events,
                            MobileEvent::ApprovalReady {
                                request_id: card.request_id,
                            },
                        );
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
                if session.lifecycle == LifecyclePhase::SuspendNow {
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
            MobileRequest::SurfaceInfo { surface } => Ok(MobileResponse::SurfaceAck { surface }),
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
            MobileRequest::ReplayOfflineDrafts => Ok(MobileResponse::OfflineDraftCount {
                count: session.drafts.len(),
            }),
            MobileRequest::BuildApprovalPayload {
                approval_id,
                allow,
                device_id,
                nonce,
            } => validate_approval_payload_field("approval_id", &approval_id)
                .and_then(|()| validate_approval_payload_field("device_id", &device_id))
                .and_then(|()| validate_approval_payload_field("nonce", &nonce))
                .map(|()| MobileResponse::CanonicalApprovalPayload {
                    bytes_to_sign: format!(
                        "srx-approve-v1|{approval_id}|{allow}|{device_id}|{nonce}"
                    )
                    .into_bytes(),
                }),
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
                                push_event_bounded(
                                    &mut session.events,
                                    MobileEvent::EditorViewportUpdated { diff: diff.clone() },
                                );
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
        let Some(ev) = session.events.pop_front() else {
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
                // Preserve queued offline drafts across suspension; clear transient UI events only.
                session.events.clear();
                session.set_last_error(None);
                push_event_bounded(&mut session.events, MobileEvent::SuspendedCleanly);
            }
            LifecyclePhase::NetworkChange => {
                push_event_bounded(&mut session.events, MobileEvent::NetworkResetRequired);
            }
            LifecyclePhase::Foreground | LifecyclePhase::BackgroundGrace => {
                push_event_bounded(
                    &mut session.events,
                    MobileEvent::LifecycleChanged { phase: parsed },
                );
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
            plugin_id: "acme.status".to_owned(),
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
            plugin_id: "acme.status".to_owned(),
            slot_id: "panel.main".to_owned(),
            title: "Status Panel".to_owned(),
            nodes: vec![
                UiSlotNode::Heading("Build Health".to_owned()),
                UiSlotNode::Text("All checks green".to_owned()),
            ],
        };
        let bad_slot = UiSlotTree {
            schema_version: 99,
            plugin_id: "acme.bad".to_owned(),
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
            plugin_id: "acme.status".to_owned(),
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
    fn ffi_rejects_approval_payload_delimiter_and_control_injection() {
        let handle = srx_mobile_create();
        assert_ne!(handle, 0);
        for (aid, did, nonce) in [
            ("a-1|true", "d-1", "n-1"),
            ("a-1", "d-1|extra", "n-1"),
            ("a-1", "d-1", "n-1\n"),
            ("", "d-1", "n-1"),
            ("a-1\u{202E}", "d-1", "n-1"),
        ] {
            let res = call_frame(
                handle,
                &MobileRequest::BuildApprovalPayload {
                    approval_id: aid.to_owned(),
                    allow: false,
                    device_id: did.to_owned(),
                    nonce: nonce.to_owned(),
                },
            );
            assert!(
                res.is_err(),
                "expected rejection for ({aid:?}, {did:?}, {nonce:?})"
            );
        }
        assert_eq!(srx_mobile_destroy(handle), SRX_MOBILE_OK);
    }
}
