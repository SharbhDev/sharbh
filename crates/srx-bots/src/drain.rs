//! Pure-Rust HTTP/1.1 two-phase `peek`/`ack` drain loop from `srx-relay` into `srx-bots`
//! profile spaces and optional `srxd` routine dispatch over `client.sock`.

use crate::profile_space::ProfileSpaceHandle;
use crate::routine::{
    StepIntentPhase, claim_step_intent_for_dispatch, find_step_intent_by_idempotency,
    mark_step_committed, release_step_intent, upsert_pending_step_intent,
};
use crate::webhook::{
    DrainVerifiedItem, PeekedMailboxItem, RelayWebhookDrainer, VerifiedWebhook,
    decode_peeked_mailbox_envelope,
};
use crate::{BotError, hex_decode, hex_encode, is_invisible_format};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Hard maximum HTTP response size read from `srx-relay` (`4 MiB`).
pub const MAX_DRAIN_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Default number of mailbox envelopes requested per `peek` batch.
pub const DEFAULT_DRAIN_BATCH_LIMIT: usize = 64;
/// Maximum number of `peek` batches processed in one [`drain_relay_to_profile`] invocation.
pub const MAX_DRAIN_BATCHES: usize = 64;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PREVIEW_BYTES: usize = 256;
const MAX_BEARER_TOKEN_BYTES: usize = 512;
/// Lease of one dispatch claim (120 s). Another drain does not dispatch a webhook with a live
/// claim, and it can take over the claim of a crashed drain after the lease ends.
pub const DRAIN_DISPATCH_LEASE_NS: i64 = 120_000_000_000;

/// Configuration for one live HTTP `peek`/`ack` drain run against `srx-relay`.
#[derive(Debug, Clone)]
pub struct RelayHttpDrainConfig {
    pub relay_addr: String,
    pub bearer_token: String,
    pub recipient_node_id: [u8; 32],
    pub batch_limit: usize,
    pub max_batches: usize,
    pub allow_remote: bool,
    pub daemon_state_dir: Option<PathBuf>,
}

/// Summary of one verified webhook persisted as a durable step intent (and dispatched to `srxd`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchedRoutineRecord {
    pub intent_id_hex: String,
    pub run_id_hex: String,
    pub daemon_run_id: Option<String>,
    pub daemon_task_id: Option<String>,
    pub nonce: String,
    pub payload_bytes: usize,
}

/// Aggregate report emitted by [`drain_relay_to_profile`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveDrainReport {
    pub batches_processed: usize,
    pub peeked_envelopes: usize,
    pub verified_webhooks: usize,
    pub replayed_envelopes: usize,
    pub rejected_envelopes: usize,
    /// Envelopes left in the mailbox this run for a later drain: a transient storage or
    /// replay-cache error, a webhook skipped because a claim is held or `srxd` is unreachable, or
    /// a webhook whose dispatch failed.
    pub deferred_envelopes: usize,
    pub acked_envelopes: usize,
    pub pending_incomplete_manifests: usize,
    pub dispatched_routines: Vec<DispatchedRoutineRecord>,
    pub next_cursor: u64,
}

fn has_unsafe_header_chars(raw: &str) -> bool {
    raw.chars()
        .any(|c| c.is_control() || is_invisible_format(c) || c == '\r' || c == '\n')
}

fn validate_drain_config(
    cfg: &RelayHttpDrainConfig,
) -> Result<(SocketAddr, usize, usize), BotError> {
    if cfg.relay_addr.trim().is_empty() || has_unsafe_header_chars(&cfg.relay_addr) {
        return Err(BotError::InvalidInput(
            "relay_addr must be non-empty without control/CRLF/BiDi chars".to_owned(),
        ));
    }
    if cfg.bearer_token.trim().is_empty()
        || cfg.bearer_token.len() > MAX_BEARER_TOKEN_BYTES
        || cfg.bearer_token != cfg.bearer_token.trim()
        || has_unsafe_header_chars(&cfg.bearer_token)
    {
        return Err(BotError::InvalidInput(
            "bearer_token must be 1..=512 trimmed bytes without control/CRLF/BiDi chars".to_owned(),
        ));
    }
    if cfg.recipient_node_id == [0u8; 32] {
        return Err(BotError::InvalidInput(
            "recipient_node_id must not be all zeros".to_owned(),
        ));
    }
    let addr = match cfg.relay_addr.parse::<SocketAddr>() {
        Ok(sa) => sa,
        Err(_) => cfg
            .relay_addr
            .to_socket_addrs()
            .map_err(|e| BotError::Io(format!("resolve relay_addr '{}': {e}", cfg.relay_addr)))?
            .next()
            .ok_or_else(|| {
                BotError::InvalidInput(format!(
                    "relay_addr '{}' resolved to zero addresses",
                    cfg.relay_addr
                ))
            })?,
    };
    if !addr.ip().is_loopback() && !cfg.allow_remote {
        return Err(BotError::PolicyDenied(
            "non-loopback relay_addr requires --allow-remote".to_owned(),
        ));
    }
    let batch_limit = cfg.batch_limit.clamp(1, 256);
    let max_batches = cfg.max_batches.clamp(1, MAX_DRAIN_BATCHES);
    Ok((addr, batch_limit, max_batches))
}

fn http_post_json(
    addr: SocketAddr,
    host_header: &str,
    path: &str,
    bearer_token: &str,
    body_json: &serde_json::Value,
) -> Result<(u16, serde_json::Value), BotError> {
    let payload = serde_json::to_vec(body_json)
        .map_err(|e| BotError::InvalidInput(format!("encode relay HTTP JSON: {e}")))?;
    let mut stream = TcpStream::connect_timeout(&addr, HTTP_IO_TIMEOUT)
        .map_err(|e| BotError::Io(format!("connect srx-relay {addr}: {e}")))?;
    let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));

    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer {bearer_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|e| BotError::Io(format!("write srx-relay HTTP head: {e}")))?;
    stream
        .write_all(&payload)
        .map_err(|e| BotError::Io(format!("write srx-relay HTTP body: {e}")))?;
    stream
        .flush()
        .map_err(|e| BotError::Io(format!("flush srx-relay HTTP request: {e}")))?;

    let mut raw = Vec::new();
    let limit = (MAX_DRAIN_HTTP_RESPONSE_BYTES as u64).saturating_add(1);
    stream
        .take(limit)
        .read_to_end(&mut raw)
        .map_err(|e| BotError::Io(format!("read srx-relay HTTP response: {e}")))?;
    if raw.len() > MAX_DRAIN_HTTP_RESPONSE_BYTES {
        return Err(BotError::PayloadTooLarge {
            actual_bytes: raw.len(),
            max_bytes: MAX_DRAIN_HTTP_RESPONSE_BYTES,
        });
    }
    let text = String::from_utf8_lossy(&raw);
    let Some((resp_head, resp_body)) = text.split_once("\r\n\r\n") else {
        return Err(BotError::Io(
            "malformed HTTP response from srx-relay (missing header terminator)".to_owned(),
        ));
    };
    let status = resp_head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| BotError::Io("malformed HTTP status line from srx-relay".to_owned()))?;
    let json = if resp_body.trim().is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(resp_body)
            .map_err(|e| BotError::Io(format!("invalid JSON body from srx-relay: {e}")))?
    };
    Ok((status, json))
}

fn sanitize_preview(raw: &[u8], max_bytes: usize) -> String {
    let slice = &raw[..raw.len().min(max_bytes)];
    let lossy = String::from_utf8_lossy(slice);
    let scrubbed = LinearSecretMatcher::new().redact(&lossy).0;
    let mut out = String::with_capacity(scrubbed.len().min(max_bytes));
    for ch in scrubbed.chars() {
        if ch.is_control() || is_invisible_format(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

fn decode_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N], BotError> {
    let bytes = hex_decode(raw)?;
    if bytes.len() != N {
        return Err(BotError::InvalidInput(format!(
            "expected {N} decoded hex bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(unix)]
fn dispatch_webhook_to_srxd(
    state_dir: &Path,
    profile_slug: &str,
    verified: &VerifiedWebhook,
) -> Result<(String, String), BotError> {
    use srx_proto::{
        CMD_RUN_CREATE, CMD_TASK_CREATE, LocalRpcClient, RunCreateReq, RunRecord, SocketPlane,
        TaskCreateReq, TaskRecord,
    };

    let sock = state_dir.join("client.sock");
    let mut client = LocalRpcClient::connect(&sock, SocketPlane::Client)
        .map_err(|e| BotError::DaemonUnreachable(format!("connect srxd client.sock: {e}")))?;
    let safe_nonce = sanitize_preview(verified.nonce.as_bytes(), 64);
    let preview = sanitize_preview(&verified.body, MAX_PREVIEW_BYTES);
    let body_sha_hex = hex_encode(&Sha256::digest(&verified.body));

    let run_req = RunCreateReq {
        name: format!("bot:{profile_slug}:{safe_nonce}"),
        worktree_id: None,
        max_depth: Some(1),
    };
    let run_body = serde_json::to_vec(&run_req)
        .map_err(|e| BotError::InvalidInput(format!("encode RunCreateReq: {e}")))?;
    let run_raw = client
        .call_raw(CMD_RUN_CREATE, run_body)
        .map_err(|e| BotError::Io(format!("srxd CMD_RUN_CREATE failed: {e}")))?;
    let run: RunRecord = serde_json::from_slice(&run_raw)
        .map_err(|e| BotError::Io(format!("decode RunRecord: {e}")))?;

    let task_req = TaskCreateReq {
        run_id: run.id.clone(),
        title: format!("webhook:{safe_nonce}"),
        spec: format!(
            "trust_rank=UntrustedExternal; bytes={}; sha256={body_sha_hex}; preview={preview}",
            verified.body.len()
        ),
        depends_on: Vec::new(),
    };
    let task_body = serde_json::to_vec(&task_req)
        .map_err(|e| BotError::InvalidInput(format!("encode TaskCreateReq: {e}")))?;
    let task_raw = client
        .call_raw(CMD_TASK_CREATE, task_body)
        .map_err(|e| BotError::Io(format!("srxd CMD_TASK_CREATE failed: {e}")))?;
    let task: TaskRecord = serde_json::from_slice(&task_raw)
        .map_err(|e| BotError::Io(format!("decode TaskRecord: {e}")))?;
    Ok((run.id, task.id))
}

#[cfg(not(unix))]
fn dispatch_webhook_to_srxd(
    _state_dir: &Path,
    _profile_slug: &str,
    _verified: &VerifiedWebhook,
) -> Result<(String, String), BotError> {
    Err(BotError::Io(
        "srxd client.sock routine dispatch requires Unix".to_owned(),
    ))
}

fn webhook_idempotency_key(slug: &str, verified: &VerifiedWebhook) -> [u8; 32] {
    let body_sha = Sha256::digest(&verified.body);
    let mut hasher = Sha256::new();
    hasher.update(b"SRX-WEBHOOK-INTENT-V1\0");
    hasher.update(slug.as_bytes());
    hasher.update(b"\0");
    hasher.update(verified.nonce.as_bytes());
    hasher.update(b"\0");
    hasher.update(body_sha);
    hasher.finalize().into()
}

/// Decision for one verified webhook after the drain consults its durable step intent.
#[cfg_attr(test, derive(Debug))]
struct ItemAction {
    /// Ack the envelope now, because processing is durably complete or safely suppressed.
    ack: bool,
    /// Count the webhook as a fresh verified dispatch.
    verified: bool,
    /// Count the envelope as a suppressed replay.
    replayed: bool,
    /// Dispatch record to report, when a run was created or a `Pending` intent was opened.
    record: Option<DispatchedRoutineRecord>,
}

impl ItemAction {
    /// Leave the envelope in the mailbox for a later drain and report nothing.
    fn skip() -> Self {
        Self {
            ack: false,
            verified: false,
            replayed: false,
            record: None,
        }
    }

    /// Ack a duplicate that an earlier drain already finished.
    fn suppressed() -> Self {
        Self {
            ack: true,
            verified: false,
            replayed: true,
            record: None,
        }
    }
}

/// Finishes one verified webhook against its durable step intent, then returns the ack decision.
///
/// The intent, keyed by the idempotency key, is the completion source of truth. A `Committed` or
/// `Aborted` intent is finished, so suppress and ack. An `AmbiguousInFlight` intent waits for a
/// human decision, so skip without ack. Without a daemon the drain records the webhook as a
/// `Pending` intent and acks it, and never dispatches; it leaves a row another drain is
/// dispatching for that drain. With a daemon the drain claims the intent under a lease, dispatches,
/// and commits. A lost claim steps back; a failed dispatch releases the claim and returns the
/// error. When `dispatch_blocked` is set (`srxd` was already unreachable this run), the drain does
/// not try to dispatch again; it acks a finished intent but leaves an unfinished one unacked.
fn complete_verified_item(
    handle: &ProfileSpaceHandle,
    daemon_state_dir: Option<&Path>,
    cas_subkey: &[u8; 32],
    item: &DrainVerifiedItem,
    now_ns: i64,
    dispatch_blocked: bool,
) -> Result<ItemAction, BotError> {
    let idem_key = webhook_idempotency_key(&handle.slug, &item.webhook);
    let existing = find_step_intent_by_idempotency(&handle.store, &idem_key)?;
    if let Some(ref rec) = existing {
        match rec.phase {
            StepIntentPhase::Committed | StepIntentPhase::Aborted => {
                return Ok(ItemAction::suppressed());
            }
            StepIntentPhase::AmbiguousInFlight => {
                return Ok(ItemAction::skip());
            }
            StepIntentPhase::Pending | StepIntentPhase::Dispatching => {}
        }
    }

    let Some(state_dir) = daemon_state_dir else {
        let (record, created) = upsert_pending_step_intent(
            &handle.store,
            idem_key,
            &item.webhook.body,
            &handle.cas_dir,
            cas_subkey,
            now_ns,
        )?;
        if !created {
            // The row already existed. Decide from the phase this upsert read, not the earlier
            // top-of-function read that can be stale. A concurrent claim can still arrive after
            // this read, so this does not close the race; it only acts on the freshest phase.
            return Ok(match record.phase {
                // Another drain is dispatching this webhook, or a human must resolve it. Do not
                // ack now; if that drain fails it must retry.
                StepIntentPhase::Dispatching | StepIntentPhase::AmbiguousInFlight => {
                    ItemAction::skip()
                }
                // Already recorded, committed, or aborted. Suppress and ack the duplicate.
                StepIntentPhase::Pending
                | StepIntentPhase::Committed
                | StepIntentPhase::Aborted => ItemAction::suppressed(),
            });
        }
        return Ok(ItemAction {
            ack: true,
            verified: true,
            replayed: false,
            record: Some(DispatchedRoutineRecord {
                intent_id_hex: hex_encode(&record.intent_id),
                run_id_hex: hex_encode(&record.run_id),
                daemon_run_id: None,
                daemon_task_id: None,
                nonce: item.webhook.nonce.clone(),
                payload_bytes: item.webhook.body.len(),
            }),
        });
    };

    if dispatch_blocked {
        // srxd is already unreachable this run. Do not open or claim an intent; leave the envelope
        // in the mailbox for a later drain.
        return Ok(ItemAction::skip());
    }

    let (record, _created) = upsert_pending_step_intent(
        &handle.store,
        idem_key,
        &item.webhook.body,
        &handle.cas_dir,
        cas_subkey,
        now_ns,
    )?;

    if !claim_step_intent_for_dispatch(
        &handle.store,
        record.intent_id,
        now_ns,
        DRAIN_DISPATCH_LEASE_NS,
    )? {
        return match find_step_intent_by_idempotency(&handle.store, &idem_key)?.map(|r| r.phase) {
            Some(StepIntentPhase::Committed | StepIntentPhase::Aborted) => {
                Ok(ItemAction::suppressed())
            }
            _ => Ok(ItemAction::skip()),
        };
    }

    match dispatch_webhook_to_srxd(state_dir, &handle.slug, &item.webhook) {
        Ok((daemon_run_id, daemon_task_id)) => {
            mark_step_committed(&handle.store, record.intent_id, now_ns)?;
            Ok(ItemAction {
                ack: true,
                verified: true,
                replayed: false,
                record: Some(DispatchedRoutineRecord {
                    intent_id_hex: hex_encode(&record.intent_id),
                    run_id_hex: hex_encode(&record.run_id),
                    daemon_run_id: Some(daemon_run_id),
                    daemon_task_id: Some(daemon_task_id),
                    nonce: item.webhook.nonce.clone(),
                    payload_bytes: item.webhook.body.len(),
                }),
            })
        }
        Err(err) => {
            // Release the claim we made at now_ns so the next drain retries at once. Keep the
            // dispatch error even if the release fails.
            let _ = release_step_intent(&handle.store, record.intent_id, now_ns);
            Err(err)
        }
    }
}

/// Drains unexpired `BlindMailbox` envelopes from `srx-relay` via two-phase HTTP `peek`/`ack`.
///
/// The durable `bot_step_intents` row, not the replay cache, decides whether a webhook is complete.
/// With `srxd`, the drain claims the intent, dispatches `CMD_RUN_CREATE`/`CMD_TASK_CREATE`, and
/// commits the intent BEFORE `POST /mailbox/ack`. Without `srxd`, it keeps the intent `Pending` and
/// acks. An envelope that is not complete stays in the mailbox for a later drain.
///
/// One failing webhook does not block the others. The drain keeps the first error, finishes and
/// acks the other items and batches, stops dispatching after `srxd` becomes unreachable, and
/// returns the error at the end, so the caller still fails.
///
/// Delivery is at-least-once, because `srxd` run and task creation are not idempotent. A later
/// drain can create a second run when only `CMD_RUN_CREATE` succeeds, when the reply is lost, when
/// a dispatch is longer than the lease, or when the intent is not committed after the dispatch.
pub fn drain_relay_to_profile(
    cfg: &RelayHttpDrainConfig,
    handle: &ProfileSpaceHandle,
    cas_subkey: &[u8; 32],
    drainer: &mut RelayWebhookDrainer,
    now_ns: i64,
) -> Result<LiveDrainReport, BotError> {
    let (addr, mut batch_limit, max_batches) = validate_drain_config(cfg)?;
    let recipient_hex = hex_encode(&cfg.recipient_node_id);
    let mut report = LiveDrainReport::default();
    let mut cursor = 0u64;
    let started = Instant::now();
    // Keep the first dispatch error and finish the rest of the run, then return it so the caller
    // still fails. Once srxd is unreachable, stop trying to dispatch to avoid one failure per item.
    let mut first_error: Option<BotError> = None;
    let mut srxd_unreachable = false;
    // Idempotency keys whose dispatch failed in this drain. A later copy of the same webhook in
    // the same drain must not dispatch again, or it can create a second run for one webhook.
    let mut failed_keys: HashSet<[u8; 32]> = HashSet::new();

    for _ in 0..max_batches {
        let (status, peek_json) = loop {
            let peek_req = serde_json::json!({
                "recipient_node_id_hex": recipient_hex,
                "after_seq": cursor,
                "limit": batch_limit,
            });
            match http_post_json(
                addr,
                &cfg.relay_addr,
                "/api/v1/identity/mailbox/peek",
                &cfg.bearer_token,
                &peek_req,
            ) {
                // The relay limits a peek by count, not by bytes. Ask for half as many large
                // envelopes, or each later drain fails at the same place and acks nothing.
                Err(BotError::PayloadTooLarge { .. }) if batch_limit > 1 => batch_limit /= 2,
                other => break other?,
            }
        };
        if status != 200 {
            return Err(BotError::Io(format!(
                "srx-relay mailbox peek returned HTTP {status}: {peek_json}"
            )));
        }
        let envs = peek_json
            .get("envelopes")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| BotError::Io("srx-relay peek missing 'envelopes' array".to_owned()))?;
        if envs.is_empty() {
            break;
        }
        report.batches_processed = report.batches_processed.saturating_add(1);
        report.peeked_envelopes = report.peeked_envelopes.saturating_add(envs.len());

        let mut items: Vec<PeekedMailboxItem> = Vec::with_capacity(envs.len());
        let mut malformed_ids: Vec<[u8; 16]> = Vec::new();
        let mut batch_max_seq = cursor;
        for env in envs {
            let seq = env
                .get("seq")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            batch_max_seq = batch_max_seq.max(seq);
            let Some(id_hex) = env
                .get("envelope_id_hex")
                .and_then(serde_json::Value::as_str)
            else {
                return Err(BotError::Io(
                    "srx-relay peek envelope missing envelope_id_hex".to_owned(),
                ));
            };
            let env_id = decode_hex_fixed::<16>(id_hex)?;
            let Some(ct_hex) = env
                .get("ciphertext_hex")
                .and_then(serde_json::Value::as_str)
            else {
                malformed_ids.push(env_id);
                continue;
            };
            let Ok(ct_bytes) = hex_decode(ct_hex) else {
                malformed_ids.push(env_id);
                continue;
            };
            match decode_peeked_mailbox_envelope(env_id, seq, &ct_bytes) {
                Ok(item) => items.push(item),
                Err(_) => malformed_ids.push(env_id),
            }
        }

        let outcome = drainer.drain_peeked_batch(&items, now_ns)?;
        report.rejected_envelopes = report
            .rejected_envelopes
            .saturating_add(outcome.rejected_envelope_ids.len() + malformed_ids.len());
        report.deferred_envelopes = report
            .deferred_envelopes
            .saturating_add(outcome.deferred_envelope_ids.len());
        report.pending_incomplete_manifests = outcome.pending_incomplete_manifests;

        // Phase 1 commit: finish each verified webhook durably BEFORE ack. Rejected and malformed
        // envelopes are acked to drop them. A deferred envelope is left in the mailbox for the
        // next drain: a transient storage or cache error, a skipped item, or a failed dispatch. A
        // verified envelope is acked only when its step intent is durably finished, so a failure
        // here leaves it for the next drain.
        let mut to_ack: Vec<[u8; 16]> = Vec::new();
        to_ack.extend(outcome.rejected_envelope_ids.iter().copied());
        to_ack.extend(malformed_ids.iter().copied());

        for item in &outcome.verified_items {
            let idem_key = webhook_idempotency_key(&handle.slug, &item.webhook);
            if failed_keys.contains(&idem_key) {
                // An earlier copy of this webhook failed to dispatch in this drain. Skip the copy
                // without acking it, so one webhook does not open a second run.
                report.deferred_envelopes =
                    report.deferred_envelopes.saturating_add(item.env_ids.len());
                continue;
            }
            // A long drain must not claim with the time at which it started.
            let elapsed_ns = i64::try_from(started.elapsed().as_nanos()).unwrap_or(i64::MAX);
            match complete_verified_item(
                handle,
                cfg.daemon_state_dir.as_deref(),
                cas_subkey,
                item,
                now_ns.saturating_add(elapsed_ns),
                srxd_unreachable,
            ) {
                Ok(action) => {
                    if action.verified {
                        report.verified_webhooks = report.verified_webhooks.saturating_add(1);
                    }
                    if action.replayed {
                        report.replayed_envelopes =
                            report.replayed_envelopes.saturating_add(item.env_ids.len());
                    }
                    if let Some(record) = action.record {
                        report.dispatched_routines.push(record);
                    }
                    if action.ack {
                        to_ack.extend(item.env_ids.iter().copied());
                    } else {
                        // Skipped this run (a held claim or an unreachable daemon). Count the
                        // envelopes left in the mailbox for a later drain.
                        report.deferred_envelopes =
                            report.deferred_envelopes.saturating_add(item.env_ids.len());
                    }
                }
                Err(err) => {
                    // Leave this envelope unacked for a later drain. Keep the first error, note a
                    // dead daemon so later items skip the dispatch, remember the failed key so a
                    // copy in this drain does not dispatch again, and finish acking the rest.
                    if matches!(err, BotError::DaemonUnreachable(_)) {
                        srxd_unreachable = true;
                    }
                    failed_keys.insert(idem_key);
                    report.deferred_envelopes =
                        report.deferred_envelopes.saturating_add(item.env_ids.len());
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }

        // Phase 2 ack: only the envelopes whose processing is durably complete.
        if !to_ack.is_empty() {
            let ack_hex: Vec<String> = to_ack.iter().map(|id| hex_encode(id)).collect();
            let ack_req = serde_json::json!({
                "recipient_node_id_hex": recipient_hex,
                "envelope_ids_hex": ack_hex,
            });
            let (ack_status, ack_json) = http_post_json(
                addr,
                &cfg.relay_addr,
                "/api/v1/identity/mailbox/ack",
                &cfg.bearer_token,
                &ack_req,
            )?;
            if ack_status != 200 {
                return Err(BotError::Io(format!(
                    "srx-relay mailbox ack returned HTTP {ack_status}: {ack_json}"
                )));
            }
            let acked = ack_json
                .get("acked")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as usize;
            report.acked_envelopes = report.acked_envelopes.saturating_add(acked);
        }

        cursor = outcome.next_cursor.max(batch_max_seq);
        report.next_cursor = cursor;
        if envs.len() < batch_limit {
            break;
        }
    }

    if let Some(err) = first_error {
        return Err(err);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_drain_config_rejects_remote_without_flag_and_crlf_headers() {
        let remote = RelayHttpDrainConfig {
            relay_addr: "203.0.113.10:7840".to_owned(),
            bearer_token: "tok-123".to_owned(),
            recipient_node_id: [0x11u8; 32],
            batch_limit: 16,
            max_batches: 4,
            allow_remote: false,
            daemon_state_dir: None,
        };
        assert!(matches!(
            validate_drain_config(&remote),
            Err(BotError::PolicyDenied(_))
        ));
        assert!(
            validate_drain_config(&RelayHttpDrainConfig {
                allow_remote: true,
                ..remote.clone()
            })
            .is_ok()
        );
        assert!(
            validate_drain_config(&RelayHttpDrainConfig {
                relay_addr: "127.0.0.1:7840".to_owned(),
                bearer_token: "bad\r\ntok".to_owned(),
                ..remote
            })
            .is_err()
        );
    }

    #[test]
    fn sanitize_preview_strips_controls_bidi_and_secrets() {
        let raw = b"hello\x00\x07\xE2\x80\xAE token=sk-1234567890abcdefghijklmnop world";
        let clean = sanitize_preview(raw, 128);
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains("sk-1234567890abcdefghijklmnop"));
        assert!(clean.contains("hello"));
    }

    use crate::profile_space::create_profile_space;
    use rusqlite::params;
    use srx_proto::TrustRank;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-drain-ut-{tag}-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn mk_item(nonce: &str, body: &[u8]) -> DrainVerifiedItem {
        DrainVerifiedItem {
            webhook: VerifiedWebhook {
                timestamp_secs: 1_700_000_000,
                nonce: nonce.to_owned(),
                body: body.to_vec(),
                trust_rank: TrustRank::UntrustedExternal,
            },
            env_ids: vec![[0x55u8; 16]],
        }
    }

    fn seed_intent(handle: &ProfileSpaceHandle, idem: &[u8; 32], phase: &str, updated_ns: i64) {
        handle
            .store
            .with_conn_mut(|conn| {
                conn.execute(
                    "INSERT INTO bot_step_intents \
                     (intent_id, run_id, idempotency_key, phase, non_idempotent, payload_ref, updated_ns) \
                     VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
                    params![
                        &[0xa1u8; 16][..],
                        &[0xa2u8; 16][..],
                        &idem[..],
                        phase,
                        &[0xa3u8; 32][..],
                        updated_ns,
                    ],
                )
                .map_err(|e| BotError::Storage(format!("seed intent: {e}")))?;
                Ok(())
            })
            .unwrap_or_else(|e| panic!("seed intent: {e}"));
    }

    fn phase_of(handle: &ProfileSpaceHandle, idem: &[u8; 32]) -> Option<StepIntentPhase> {
        find_step_intent_by_idempotency(&handle.store, idem)
            .unwrap_or_else(|e| panic!("find intent: {e}"))
            .map(|r| r.phase)
    }

    const CAS_KEY: [u8; 32] = [0x11u8; 32];
    const UT_NOW: i64 = 1_700_000_000 * 1_000_000_000;

    #[test]
    fn complete_item_suppresses_committed_and_aborted_intents() {
        for phase in ["Committed", "Aborted"] {
            let dir = unique_dir(&format!("fin-{phase}"));
            let handle = create_profile_space(&dir, "ops-bot")
                .unwrap_or_else(|e| panic!("create space: {e}"));
            let item = mk_item(&format!("Ev-{phase}"), b"finished");
            let idem = webhook_idempotency_key(&handle.slug, &item.webhook);
            seed_intent(&handle, &idem, phase, UT_NOW);

            let action = complete_verified_item(&handle, None, &CAS_KEY, &item, UT_NOW + 1, false)
                .unwrap_or_else(|e| panic!("complete {phase}: {e}"));
            assert!(action.ack, "{phase} is acked");
            assert!(action.replayed, "{phase} counts as suppressed");
            assert!(!action.verified, "{phase} does not dispatch again");
            assert!(action.record.is_none());
            assert_eq!(
                phase_of(&handle, &idem).map(|p| p.as_str()),
                Some(phase),
                "{phase} phase is unchanged"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn complete_item_skips_ambiguous_in_flight_without_ack() {
        let dir = unique_dir("ambig");
        let handle =
            create_profile_space(&dir, "ops-bot").unwrap_or_else(|e| panic!("create space: {e}"));
        let item = mk_item("Ev-Ambig", b"ambiguous");
        let idem = webhook_idempotency_key(&handle.slug, &item.webhook);
        seed_intent(&handle, &idem, "AmbiguousInFlight", UT_NOW);

        let action = complete_verified_item(&handle, None, &CAS_KEY, &item, UT_NOW + 1, false)
            .unwrap_or_else(|e| panic!("complete ambiguous: {e}"));
        assert!(
            !action.ack,
            "an ambiguous intent is left unacked for a human"
        );
        assert!(!action.verified);
        assert!(!action.replayed);
        assert_eq!(
            phase_of(&handle, &idem),
            Some(StepIntentPhase::AmbiguousInFlight),
            "the ambiguous intent is untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn complete_item_without_daemon_skips_a_live_claim() {
        // A drain without a daemon must not ack a row another drain is dispatching; that claim can
        // still fail and must be retried.
        let dir = unique_dir("nodaemon-live");
        let handle =
            create_profile_space(&dir, "ops-bot").unwrap_or_else(|e| panic!("create space: {e}"));
        let item = mk_item("Ev-NoDaemonLive", b"live claim");
        let idem = webhook_idempotency_key(&handle.slug, &item.webhook);
        seed_intent(&handle, &idem, "Dispatching", UT_NOW);

        let action = complete_verified_item(&handle, None, &CAS_KEY, &item, UT_NOW + 1, false)
            .unwrap_or_else(|e| panic!("complete: {e}"));
        assert!(!action.ack, "a live claim is left unacked without a daemon");
        assert!(!action.verified && !action.replayed);
        assert_eq!(
            phase_of(&handle, &idem),
            Some(StepIntentPhase::Dispatching),
            "the live claim is untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn complete_item_skips_a_live_claim_held_by_a_concurrent_drain() {
        let dir = unique_dir("liveclaim");
        let handle =
            create_profile_space(&dir, "ops-bot").unwrap_or_else(|e| panic!("create space: {e}"));
        let missing = unique_dir("liveclaim-missing");
        std::fs::create_dir_all(&missing).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let item = mk_item("Ev-Live", b"live claim");
        let idem = webhook_idempotency_key(&handle.slug, &item.webhook);

        // Another drain holds a fresh Dispatching claim inside the lease.
        seed_intent(&handle, &idem, "Dispatching", UT_NOW);
        let action =
            complete_verified_item(&handle, Some(&missing), &CAS_KEY, &item, UT_NOW + 1, false)
                .unwrap_or_else(|e| panic!("complete live: {e}"));
        assert!(!action.ack, "a live claim is left unacked");
        assert!(!action.verified);
        assert_eq!(
            phase_of(&handle, &idem),
            Some(StepIntentPhase::Dispatching),
            "the live claim is untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&missing);
    }

    #[test]
    fn complete_item_reclaims_stale_claim_then_releases_on_dispatch_error() {
        let dir = unique_dir("staleclaim");
        let handle =
            create_profile_space(&dir, "ops-bot").unwrap_or_else(|e| panic!("create space: {e}"));
        let missing = unique_dir("staleclaim-missing");
        std::fs::create_dir_all(&missing).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let item = mk_item("Ev-Stale", b"stale claim");
        let idem = webhook_idempotency_key(&handle.slug, &item.webhook);

        // A crashed drain left a Dispatching row older than the lease.
        let stale_ns = UT_NOW - DRAIN_DISPATCH_LEASE_NS - 1;
        seed_intent(&handle, &idem, "Dispatching", stale_ns);

        // This drain reclaims it, then srxd dispatch fails, so the claim is released to Pending.
        let result =
            complete_verified_item(&handle, Some(&missing), &CAS_KEY, &item, UT_NOW, false);
        assert!(
            matches!(result, Err(BotError::DaemonUnreachable(_))),
            "a failed dispatch returns the daemon error: {result:?}"
        );
        assert_eq!(
            phase_of(&handle, &idem),
            Some(StepIntentPhase::Pending),
            "the claim is released for the next drain"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&missing);
    }

    #[test]
    fn complete_item_does_not_dispatch_when_blocked() {
        // Once srxd is unreachable this run, a fresh item is skipped without a connect attempt and
        // without an intent row, so a later drain retries it.
        let dir = unique_dir("blocked");
        let handle =
            create_profile_space(&dir, "ops-bot").unwrap_or_else(|e| panic!("create space: {e}"));
        let missing = unique_dir("blocked-missing");
        std::fs::create_dir_all(&missing).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let item = mk_item("Ev-Blocked", b"blocked body");
        let idem = webhook_idempotency_key(&handle.slug, &item.webhook);

        let action = complete_verified_item(&handle, Some(&missing), &CAS_KEY, &item, UT_NOW, true)
            .unwrap_or_else(|e| panic!("complete blocked: {e}"));
        assert!(!action.ack && !action.verified, "a blocked item is skipped");
        assert_eq!(
            phase_of(&handle, &idem),
            None,
            "no intent is opened when blocked"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&missing);
    }

    #[test]
    fn idempotency_key_ignores_timestamp_and_envelope_id() {
        // The key hashes the slug, nonce, and body, not the timestamp, so the same delivery with a
        // later received time and a new envelope id maps to one intent.
        let early = VerifiedWebhook {
            timestamp_secs: 1_700_000_000,
            nonce: "11111111-2222-3333-4444-555555555555".to_owned(),
            body: b"{\"action\":\"opened\"}".to_vec(),
            trust_rank: TrustRank::UntrustedExternal,
        };
        let later = VerifiedWebhook {
            timestamp_secs: 1_700_099_999,
            ..early.clone()
        };
        assert_eq!(
            webhook_idempotency_key("ops-bot", &early),
            webhook_idempotency_key("ops-bot", &later),
            "a later timestamp must not change the key"
        );
        let other_body = VerifiedWebhook {
            body: b"{\"action\":\"closed\"}".to_vec(),
            ..early.clone()
        };
        assert_ne!(
            webhook_idempotency_key("ops-bot", &early),
            webhook_idempotency_key("ops-bot", &other_body),
            "a different body must change the key"
        );
    }
}
