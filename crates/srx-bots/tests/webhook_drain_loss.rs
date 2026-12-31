#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Regression coverage for webhook loss between local verification and relay ack.
//!
//! A verified webhook keeps a durable step intent BEFORE the drain acks the envelope. Without a
//! daemon the intent stays `Pending` and the envelope is acked; a redelivery is suppressed, so one
//! webhook is never counted twice. A dispatch failure leaves the intent below `Committed` and the
//! envelope unacked, so the next drain retries it. A transient storage or replay-cache error defers
//! the envelope without a dead-letter row, while a bad signature is rejected, acked, and recorded.
//! These tests drive a tiny in-test relay HTTP server on 127.0.0.1 and the library drain entry.
//! Full dispatch-and-commit recovery with a live daemon lives in `relay_http_drain_e2e.rs`.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use srx_bots::profile_space::derive_profile_subkey_hkdf;
use srx_bots::{
    BotStateStore, ProfileSpaceHandle, RelayHttpDrainConfig, RelayWebhookDrainer,
    RelayedWebhookPayload, StepIntentPhase, WebhookConfig, WebhookProviderProfile, WebhookVerifier,
    create_profile_space, drain_relay_to_profile, list_step_intents,
};
use srx_relay::BlindMailboxEnvelope;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-wdl-{tag}-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn slack_sig(secret: &[u8], ts: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).unwrap_or_else(|e| panic!("hmac: {e}"));
    let ts_str = ts.to_string();
    mac.update(b"v0:");
    mac.update(ts_str.as_bytes());
    mac.update(b":");
    mac.update(body);
    format!("v0={}", hex_lower(&mac.finalize().into_bytes()))
}

#[derive(Default)]
struct RelayInner {
    envelopes: BTreeMap<u64, (String, String)>,
    next_seq: u64,
    acked: Vec<String>,
}

struct FakeRelay {
    addr: SocketAddr,
    token: String,
    inner: Arc<Mutex<RelayInner>>,
}

impl FakeRelay {
    fn start(token: &str) -> Self {
        let listener =
            TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind relay: {e}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("local_addr: {e}"));
        let inner = Arc::new(Mutex::new(RelayInner::default()));
        let srv_inner = Arc::clone(&inner);
        let srv_token = token.to_owned();
        std::thread::spawn(move || serve(&listener, &srv_inner, &srv_token));
        Self {
            addr,
            token: token.to_owned(),
            inner,
        }
    }

    fn deposit(
        &self,
        env_id: [u8; 16],
        recipient: [u8; 32],
        sender: [u8; 32],
        now_ns: i64,
        plaintext: &[u8],
    ) {
        let padded = BlindMailboxEnvelope::new_padded(
            env_id,
            recipient,
            sender,
            now_ns + 1_000_000_000_000,
            plaintext,
        )
        .unwrap_or_else(|e| panic!("pad envelope: {e}"));
        let mut guard = self.inner.lock().unwrap_or_else(|e| panic!("lock: {e}"));
        guard.next_seq += 1;
        let seq = guard.next_seq;
        guard
            .envelopes
            .insert(seq, (hex_lower(&env_id), hex_lower(&padded.mls_ciphertext)));
    }

    fn acked_ids(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| panic!("lock: {e}"))
            .acked
            .clone()
    }

    fn pending_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| panic!("lock: {e}"))
            .envelopes
            .len()
    }

    fn drain_cfg(
        &self,
        recipient: [u8; 32],
        daemon_state_dir: Option<PathBuf>,
    ) -> RelayHttpDrainConfig {
        RelayHttpDrainConfig {
            relay_addr: self.addr.to_string(),
            bearer_token: self.token.clone(),
            recipient_node_id: recipient,
            batch_limit: 16,
            max_batches: 8,
            allow_remote: false,
            daemon_state_dir,
        }
    }
}

fn serve(listener: &TcpListener, inner: &Arc<Mutex<RelayInner>>, token: &str) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let _ = handle_conn(&mut stream, inner, token);
    }
}

fn handle_conn(
    stream: &mut TcpStream,
    inner: &Arc<Mutex<RelayInner>>,
    token: &str,
) -> std::io::Result<()> {
    let peer = stream.try_clone()?;
    let mut reader = BufReader::new(peer);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut content_length = 0usize;
    let mut authorized = false;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
        if lower.contains("authorization:") && trimmed.contains(token) {
            authorized = true;
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body)?;
    let path = request_line.split_whitespace().nth(1).unwrap_or("");
    if !authorized {
        write_json(stream, 401, "{\"error\":\"unauthorized\"}");
        return Ok(());
    }
    let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    if path.ends_with("/mailbox/peek") {
        handle_peek(stream, inner, &req);
    } else if path.ends_with("/mailbox/ack") {
        handle_ack(stream, inner, &req);
    } else {
        write_json(stream, 404, "{\"error\":\"not found\"}");
    }
    Ok(())
}

fn handle_peek(stream: &mut TcpStream, inner: &Arc<Mutex<RelayInner>>, req: &serde_json::Value) {
    let after = req
        .get("after_seq")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let limit = req
        .get("limit")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(16) as usize;
    let guard = inner.lock().unwrap_or_else(|e| panic!("lock: {e}"));
    let mut envelopes = Vec::new();
    for (seq, (id_hex, ct_hex)) in guard.envelopes.iter() {
        if *seq <= after {
            continue;
        }
        if envelopes.len() >= limit {
            break;
        }
        envelopes.push(serde_json::json!({
            "seq": seq,
            "envelope_id_hex": id_hex,
            "ciphertext_hex": ct_hex,
        }));
    }
    let payload = serde_json::json!({ "envelopes": envelopes });
    write_json(stream, 200, &payload.to_string());
}

fn handle_ack(stream: &mut TcpStream, inner: &Arc<Mutex<RelayInner>>, req: &serde_json::Value) {
    let mut guard = inner.lock().unwrap_or_else(|e| panic!("lock: {e}"));
    let ids: Vec<String> = req
        .get("envelope_ids_hex")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let mut acked = 0u64;
    for id in &ids {
        let before = guard.envelopes.len();
        guard.envelopes.retain(|_, (env_id, _)| env_id != id);
        if guard.envelopes.len() != before {
            acked += 1;
        }
        guard.acked.push(id.clone());
    }
    write_json(stream, 200, &format!("{{\"acked\":{acked}}}"));
}

fn write_json(stream: &mut TcpStream, status: u16, json: &str) {
    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn subkey_for(secret: &[u8], slug: &str) -> [u8; 32] {
    let seed: [u8; 32] = Sha256::digest(secret).into();
    *derive_profile_subkey_hkdf(&seed, slug).unwrap_or_else(|e| panic!("hkdf: {e}"))
}

fn open_drainer(
    secret: &[u8],
    db_path: &Path,
    max_seen_nonces: Option<usize>,
) -> RelayWebhookDrainer {
    let store =
        Arc::new(BotStateStore::open(db_path).unwrap_or_else(|e| panic!("open bot db: {e}")));
    let mut cfg = WebhookConfig::new(secret.to_vec()).unwrap_or_else(|e| panic!("cfg: {e}"));
    cfg.max_body_bytes = 1024 * 1024;
    if let Some(cap) = max_seen_nonces {
        cfg.max_seen_nonces = cap;
    }
    RelayWebhookDrainer::new(WebhookVerifier::with_state_store(cfg, store))
}

fn slack_payload(secret: &[u8], ts: i64, key: &str, text: &str) -> RelayedWebhookPayload {
    let body =
        format!("{{\"event\":{{\"type\":\"app_mention\",\"text\":\"{text}\"}}}}").into_bytes();
    RelayedWebhookPayload {
        provider: WebhookProviderProfile::Slack,
        signature_header: slack_sig(secret, ts, &body),
        timestamp_secs: Some(ts),
        delivery_key: Some(key.to_owned()),
        received_ns: ts * 1_000_000_000,
        raw_body: body,
    }
}

fn encode_payload(payload: &RelayedWebhookPayload) -> Vec<u8> {
    serde_json::to_vec(payload).unwrap_or_else(|e| panic!("encode payload: {e}"))
}

fn committed_intents(handle: &ProfileSpaceHandle) -> usize {
    intents_in_phase(handle, StepIntentPhase::Committed)
}

fn pending_intents(handle: &ProfileSpaceHandle) -> usize {
    intents_in_phase(handle, StepIntentPhase::Pending)
}

fn intents_in_phase(handle: &ProfileSpaceHandle, phase: StepIntentPhase) -> usize {
    list_step_intents(&handle.store)
        .unwrap_or_else(|e| panic!("list intents: {e}"))
        .into_iter()
        .filter(|r| r.phase == phase)
        .count()
}

fn bad_sig_payload(ts: i64, key: &str, text: &str) -> RelayedWebhookPayload {
    let mut payload = slack_payload(b"a-different-secret-entirely", ts, key, text);
    payload.signature_header = "v0=deadbeef".to_owned();
    payload
}

const RECIPIENT: [u8; 32] = [0x42u8; 32];
const SENDER: [u8; 32] = [0x99u8; 32];
const NOW_SECS: i64 = 1_700_000_000;

#[test]
fn no_daemon_records_pending_and_dedups_redelivery() {
    // Without a daemon the drain records each webhook as a Pending intent and acks it. Copies of
    // one webhook, in one batch or on a later drain, are deduplicated, not counted again.
    let secret = b"whsec_nodaemon_0001".to_vec();
    let now_ns = NOW_SECS * 1_000_000_000;
    let relay = FakeRelay::start("tok-nodaemon");
    let a = slack_payload(&secret, NOW_SECS, "EvA", "alpha");
    let b = slack_payload(&secret, NOW_SECS, "EvB", "bravo");
    relay.deposit([0x01; 16], RECIPIENT, SENDER, now_ns, &encode_payload(&a));
    relay.deposit([0x02; 16], RECIPIENT, SENDER, now_ns, &encode_payload(&a)); // copy of A
    relay.deposit([0x03; 16], RECIPIENT, SENDER, now_ns, &encode_payload(&b));

    let dir = TempDir::new("nodaemon");
    let subkey = subkey_for(&secret, "ops-bot");
    let handle = create_profile_space(dir.path(), "ops-bot").unwrap_or_else(|e| panic!("{e}"));
    let mut drainer = open_drainer(&secret, &handle.db_path, None);
    let cfg = relay.drain_cfg(RECIPIENT, None);
    let r1 = drain_relay_to_profile(&cfg, &handle, &subkey, &mut drainer, now_ns)
        .unwrap_or_else(|e| panic!("drain 1: {e}"));
    assert_eq!(r1.verified_webhooks, 2, "A and B are each counted once");
    assert_eq!(
        r1.replayed_envelopes, 1,
        "the copy of A is a suppressed replay"
    );
    assert_eq!(relay.acked_ids().len(), 3, "all three envelopes are acked");
    assert_eq!(relay.pending_count(), 0, "the mailbox drains");
    assert_eq!(
        pending_intents(&handle),
        2,
        "two Pending intents, no daemon commit"
    );
    assert_eq!(committed_intents(&handle), 0);

    // A later redelivery of A under a new envelope id is still suppressed.
    relay.deposit([0x04; 16], RECIPIENT, SENDER, now_ns, &encode_payload(&a));
    let r2 = drain_relay_to_profile(&cfg, &handle, &subkey, &mut drainer, now_ns + 1_000)
        .unwrap_or_else(|e| panic!("drain 2: {e}"));
    assert_eq!(
        r2.verified_webhooks, 0,
        "a genuine replay does not count again"
    );
    assert_eq!(relay.acked_ids().len(), 4, "the redelivery is acked");
    assert_eq!(pending_intents(&handle), 2, "still two intents");
}

#[test]
fn transient_replay_cache_full_defers_without_dead_letter() {
    // A full replay cache is a transient error, not a bad webhook. The second webhook stays in the
    // mailbox for a later drain, with no dead-letter row, while the first is processed.
    let secret = b"whsec_cachefull_0002".to_vec();
    let now_ns = NOW_SECS * 1_000_000_000;
    let relay = FakeRelay::start("tok-cachefull");
    let first = slack_payload(&secret, NOW_SECS, "EvFirst", "first body");
    let second = slack_payload(&secret, NOW_SECS, "EvSecond", "second body");
    relay.deposit(
        [0x20; 16],
        RECIPIENT,
        SENDER,
        now_ns,
        &encode_payload(&first),
    );
    relay.deposit(
        [0x21; 16],
        RECIPIENT,
        SENDER,
        now_ns,
        &encode_payload(&second),
    );

    let dir = TempDir::new("cachefull");
    let subkey = subkey_for(&secret, "ops-bot");
    let handle = create_profile_space(dir.path(), "ops-bot").unwrap_or_else(|e| panic!("{e}"));
    let mut drainer = open_drainer(&secret, &handle.db_path, Some(1));
    let cfg = relay.drain_cfg(RECIPIENT, None);
    let r = drain_relay_to_profile(&cfg, &handle, &subkey, &mut drainer, now_ns)
        .unwrap_or_else(|e| panic!("drain: {e}"));

    assert_eq!(r.verified_webhooks, 1, "the first webhook is processed");
    assert_eq!(
        r.deferred_envelopes, 1,
        "the cache-full webhook is deferred"
    );
    assert_eq!(
        relay.acked_ids(),
        vec![hex_lower(&[0x20u8; 16])],
        "only the first is acked"
    );
    assert_eq!(
        relay.pending_count(),
        1,
        "the deferred envelope waits in the mailbox"
    );
    assert_eq!(
        handle
            .store
            .count_webhook_dlq()
            .unwrap_or_else(|e| panic!("count dlq: {e}")),
        0,
        "a transient error writes no dead-letter row"
    );
}

#[test]
fn srxd_down_does_not_block_rejected_items_or_rewrite_dlq() {
    // srxd is down for a batch of valid webhooks and one forged webhook. A failing webhook must
    // not stop the forged one being acked, every valid one waits for a later drain, the drain
    // returns an error, and a second drain does not write the forged dead-letter row again.
    let secret = b"whsec_down_0004".to_vec();
    let now_ns = NOW_SECS * 1_000_000_000;
    let relay = FakeRelay::start("tok-down");
    for i in 0..4u8 {
        let p = slack_payload(&secret, NOW_SECS, &format!("EvDown{i}"), "work");
        relay.deposit(
            [0x40 + i; 16],
            RECIPIENT,
            SENDER,
            now_ns,
            &encode_payload(&p),
        );
    }
    let forged = bad_sig_payload(NOW_SECS, "EvForged", "forged body");
    relay.deposit(
        [0x4f; 16],
        RECIPIENT,
        SENDER,
        now_ns,
        &encode_payload(&forged),
    );

    let dir = TempDir::new("down");
    let missing = TempDir::new("down-missing");
    let subkey = subkey_for(&secret, "ops-bot");
    let handle = create_profile_space(dir.path(), "ops-bot").unwrap_or_else(|e| panic!("{e}"));
    let cfg = relay.drain_cfg(RECIPIENT, Some(missing.path().to_path_buf()));

    let mut drainer1 = open_drainer(&secret, &handle.db_path, None);
    let r1 = drain_relay_to_profile(&cfg, &handle, &subkey, &mut drainer1, now_ns);
    assert!(
        r1.is_err(),
        "srxd down returns an error so the CLI exits non-zero: {r1:?}"
    );
    assert_eq!(
        relay.acked_ids(),
        vec![hex_lower(&[0x4fu8; 16])],
        "only the forged webhook is acked; every valid one waits"
    );
    assert_eq!(
        relay.pending_count(),
        4,
        "all four valid webhooks stay in the mailbox"
    );
    assert_eq!(
        handle
            .store
            .count_webhook_dlq()
            .unwrap_or_else(|e| panic!("dlq: {e}")),
        1,
        "the forged webhook is recorded once"
    );

    let mut drainer2 = open_drainer(&secret, &handle.db_path, None);
    let r2 = drain_relay_to_profile(&cfg, &handle, &subkey, &mut drainer2, now_ns + 1_000);
    assert!(
        r2.is_err(),
        "the valid webhooks still fail while srxd is down"
    );
    assert_eq!(
        handle
            .store
            .count_webhook_dlq()
            .unwrap_or_else(|e| panic!("dlq: {e}")),
        1,
        "the forged dead-letter row is not written again"
    );
}

#[cfg(unix)]
fn io_err(msg: String) -> std::io::Error {
    std::io::Error::other(msg)
}

/// Minimal fake `srxd` client-plane socket for the double-dispatch test.
///
/// It completes the handshake, answers `CMD_RUN_CREATE` with a `RunRecord`, and fails
/// `CMD_TASK_CREATE` with an error frame. So each dispatch creates a run and then returns a
/// non-`DaemonUnreachable` error, exactly the case that could re-dispatch a second copy.
#[cfg(unix)]
struct FakeSrxd {
    dir: PathBuf,
    run_creates: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(unix)]
impl FakeSrxd {
    fn start(tag: &str) -> Self {
        use std::os::unix::net::UnixListener;
        // Keep the socket path short: AF_UNIX paths must fit in SUN_LEN (about 104 bytes).
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            % 1_000_000;
        let dir = std::env::temp_dir().join(format!("sx{}-{nanos}", std::process::id() % 1000));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        let sock = dir.join("client.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("bind srxd: {e}"));
        let run_creates = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&run_creates);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    continue;
                };
                let _ = fake_srxd_handle(stream, &counter);
            }
        });
        Self { dir, run_creates }
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.clone()
    }

    fn run_creates(&self) -> usize {
        self.run_creates.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(unix)]
impl Drop for FakeSrxd {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(unix)]
fn fake_srxd_handle(
    mut stream: std::os::unix::net::UnixStream,
    run_creates: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> std::io::Result<()> {
    use srx_proto::{
        CMD_RUN_CREATE, CMD_TASK_CREATE, FrameFlags, KIND_SERVER_HELLO, ProtoVersion, RpcEnvelope,
        RunRecord, ServerHello, SocketPlane, StreamSeqTracker, read_wire_frame, write_wire_frame,
    };
    use std::sync::atomic::Ordering;

    let mut recv = StreamSeqTracker::new();
    read_wire_frame(&mut stream, true, &mut recv)
        .map_err(|e| io_err(format!("ClientHello: {e}")))?;
    let hello = ServerHello {
        negotiated: ProtoVersion::CURRENT,
        daemon_nonce: [7u8; 32],
        requires_reconnect_mac: false,
        session_caps: 0,
    };
    let hello_body =
        postcard::to_allocvec(&hello).map_err(|e| io_err(format!("encode ServerHello: {e}")))?;
    write_wire_frame(
        &mut stream,
        SocketPlane::Client,
        FrameFlags::empty(),
        0,
        &RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: KIND_SERVER_HELLO,
            body_bytes: hello_body,
            ext_bytes: Vec::new(),
        },
        true,
    )
    .map_err(|e| io_err(format!("write ServerHello: {e}")))?;
    read_wire_frame(&mut stream, true, &mut recv).map_err(|e| io_err(format!("Ready: {e}")))?;

    let mut resp_seq = 1u64;
    while let Ok((_hdr, env)) = read_wire_frame(&mut stream, false, &mut recv) {
        if env.kind == CMD_RUN_CREATE {
            run_creates.fetch_add(1, Ordering::SeqCst);
            let run = RunRecord {
                id: "run-fake-1".to_owned(),
                name: "bot:fake".to_owned(),
                worktree_id: None,
                max_depth: 1,
                status: "queued".to_owned(),
                created_ns: 0,
            };
            let body = serde_json::to_vec(&run).map_err(|e| io_err(format!("encode run: {e}")))?;
            write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::empty(),
                resp_seq,
                &RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: CMD_RUN_CREATE,
                    body_bytes: body,
                    ext_bytes: Vec::new(),
                },
                false,
            )
            .map_err(|e| io_err(format!("write run reply: {e}")))?;
            resp_seq += 1;
        } else if env.kind == CMD_TASK_CREATE {
            write_wire_frame(
                &mut stream,
                SocketPlane::Client,
                FrameFlags::ERROR,
                resp_seq,
                &RpcEnvelope {
                    proto_version: ProtoVersion::CURRENT,
                    kind: CMD_TASK_CREATE,
                    body_bytes: b"task create rejected".to_vec(),
                    ext_bytes: Vec::new(),
                },
                false,
            )
            .map_err(|e| io_err(format!("write task error: {e}")))?;
            resp_seq += 1;
        } else {
            break;
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn one_drain_does_not_dispatch_a_second_copy_after_a_dispatch_failure() {
    // Two copies of one webhook arrive in a single drain. The first copy dispatches: srxd creates
    // the run, then fails the task, so the dispatch returns a non-DaemonUnreachable error and the
    // intent steps back to Pending. The second copy must NOT dispatch again in the same drain, or
    // srxd creates a second run for one webhook. The drain remembers the failed idempotency key
    // and skips the later copy without acking it.
    let secret = b"whsec_doubledispatch_0005".to_vec();
    let now_ns = NOW_SECS * 1_000_000_000;
    let relay = FakeRelay::start("tok-double");
    let a = slack_payload(&secret, NOW_SECS, "EvDouble", "payload");
    relay.deposit([0x50; 16], RECIPIENT, SENDER, now_ns, &encode_payload(&a));
    relay.deposit([0x51; 16], RECIPIENT, SENDER, now_ns, &encode_payload(&a)); // copy of the same

    let srxd = FakeSrxd::start("double-srxd");
    let dir = TempDir::new("double");
    let subkey = subkey_for(&secret, "ops-bot");
    let handle = create_profile_space(dir.path(), "ops-bot").unwrap_or_else(|e| panic!("{e}"));
    let mut drainer = open_drainer(&secret, &handle.db_path, None);
    let cfg = relay.drain_cfg(RECIPIENT, Some(srxd.state_dir()));

    let r = drain_relay_to_profile(&cfg, &handle, &subkey, &mut drainer, now_ns);
    assert!(
        r.is_err(),
        "the task-create failure makes the drain return an error: {r:?}"
    );
    assert_eq!(
        srxd.run_creates(),
        1,
        "one webhook creates at most one run, even with a copy in the same drain"
    );
    assert!(
        relay.acked_ids().is_empty(),
        "a failed dispatch acks nothing, so a later drain retries"
    );
}

#[test]
fn backlog_above_the_response_cap_drains_with_a_smaller_batch() {
    // One padded envelope is about 128 KiB of hex, so 40 of them do not fit in one 4 MiB peek
    // response. The drain must ask for fewer envelopes instead of failing on each run.
    let secret = b"whsec_backlog_0040".to_vec();
    let now_ns = NOW_SECS * 1_000_000_000;
    let relay = FakeRelay::start("tok-backlog");
    let text = "x".repeat(4 * 1024);
    for i in 0..40u8 {
        let payload = slack_payload(&secret, NOW_SECS, &format!("Ev{i}"), &text);
        relay.deposit(
            [i + 1; 16],
            RECIPIENT,
            SENDER,
            now_ns,
            &encode_payload(&payload),
        );
    }

    let dir = TempDir::new("backlog");
    let subkey = subkey_for(&secret, "ops-bot");
    let handle = create_profile_space(dir.path(), "ops-bot").unwrap_or_else(|e| panic!("{e}"));
    let mut drainer = open_drainer(&secret, &handle.db_path, None);
    let mut cfg = relay.drain_cfg(RECIPIENT, None);
    cfg.batch_limit = srx_bots::DEFAULT_DRAIN_BATCH_LIMIT;
    let report = drain_relay_to_profile(&cfg, &handle, &subkey, &mut drainer, now_ns)
        .unwrap_or_else(|e| panic!("drain: {e}"));
    assert_eq!(report.verified_webhooks, 40);
    assert_eq!(report.acked_envelopes, 40);
    assert_eq!(relay.pending_count(), 0, "the mailbox drains");
}
