//! Integration tests for Rings Phase 2B runtime wiring (`ADR-0034`).

use async_trait::async_trait;
use serde_json::json;
use srx_agent::{
    AccountHandle, AgentLoopConfig, AgentLoopRunner, BuiltinWorkspaceTools, CacheRetention,
    CancelToken, DecisionAction, DecisionContext, FinishReason, GrammarConstraint, LlmError,
    LlmRequest, LlmTransport, LlmUsage, LoopbackProxyTransport, MAX_ACTIVE_SUBAGENTS, ModelIntent,
    StreamChunk, StreamEvent, WireProtocol, sha256_blob,
};
use srx_proto::{IdempotencyKey, SessionId};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> TestResult<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("srx-phase2b-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct StubTransport;

#[async_trait]
impl LlmTransport for StubTransport {
    async fn complete(
        &self,
        _account: &AccountHandle,
        _req: LlmRequest,
    ) -> Result<(String, LlmUsage), LlmError> {
        Ok((
            "ok".to_owned(),
            LlmUsage {
                input_tokens: 1,
                cached_input_tokens: 0,
                cache_creation_input_tokens: 0,
                output_tokens: 1,
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            },
        ))
    }

    async fn stream(
        &self,
        _account: &AccountHandle,
        _req: LlmRequest,
        _cancel: CancelToken,
    ) -> Result<(Vec<StreamChunk>, LlmUsage), LlmError> {
        Ok((
            vec![],
            LlmUsage {
                input_tokens: 1,
                cached_input_tokens: 0,
                cache_creation_input_tokens: 0,
                output_tokens: 0,
                cache_miss_reason: None,
                estimated_usd_micros: 0,
            },
        ))
    }

    async fn soft_unload(&self, _timeout_ms: u64) -> Result<(), LlmError> {
        Ok(())
    }
}

fn sample_request() -> LlmRequest {
    LlmRequest {
        session: SessionId([0x11; 16]),
        idempotency_key: IdempotencyKey([0x22; 16]),
        prefix_hash: sha256_blob(b"prefix"),
        model_id: "test-model".to_owned(),
        intent: ModelIntent::Standard,
        cache_retention: CacheRetention::None,
        grammar: GrammarConstraint::None,
        max_output_tokens: 32,
        messages_json: r#"[{"role":"user","content":"hi"}]"#.to_owned(),
        tools_json: None,
        trace_ctx: None,
    }
}

#[test]
fn todo_write_and_read_roundtrip_via_cas_with_redaction() -> TestResult {
    let dir = TempDirGuard::new("todo")?;
    let mut tools = BuiltinWorkspaceTools::new(&dir.path)?;

    let (ok, initial) = tools.execute(1, "todo_read", &json!({}));
    assert!(ok);
    assert_eq!(initial, "[]");
    assert!(tools.todo_cas_digest().is_none());

    let (ok, msg) = tools.execute(
        1,
        "todo_write",
        &json!({
            "items": [
                { "id": "1", "title": "wire todo state", "done": true },
                { "id": "2", "title": "avoid sk-proj-0123456789abcdefghijklmnopqrstuvwxyz", "done": false }
            ]
        }),
    );
    assert!(ok, "todo_write failed: {msg}");
    assert!(tools.todo_cas_digest().is_some());

    let (ok, read_back) = tools.execute(2, "todo_read", &json!({}));
    assert!(ok);
    assert!(read_back.contains("wire todo state"));
    assert!(!read_back.contains("sk-proj-0123456789abcdefghijklmnopqrstuvwxyz"));

    let too_many: Vec<_> = (0..201).map(|i| json!({ "id": i })).collect();
    let (ok, cap_err) = tools.execute(3, "todo_write", &json!({ "items": too_many }));
    assert!(!ok);
    assert!(cap_err.contains("200"));
    Ok(())
}

#[test]
fn subagent_delegation_is_stateful_and_bounded_at_16() -> TestResult {
    let dir = TempDirGuard::new("subagent")?;
    let mut tools = BuiltinWorkspaceTools::new(&dir.path)?;

    let (ok, missing_err) = tools.execute(1, "subagent_spawn", &json!({}));
    assert!(!ok);
    assert!(missing_err.contains("missing required string argument"));

    for idx in 1..=MAX_ACTIVE_SUBAGENTS {
        let (ok, out) = tools.execute(
            idx as u64,
            "subagent_spawn",
            &json!({ "prompt": format!("task-{idx}") }),
        );
        assert!(ok, "spawn {idx} failed: {out}");
        let parsed: serde_json::Value = serde_json::from_str(&out)?;
        assert_eq!(parsed["delegation_id"], format!("sub-{idx}"));
        assert_eq!(parsed["active_subagents"], idx);
        assert_eq!(parsed["max_active_subagents"], MAX_ACTIVE_SUBAGENTS);
    }

    assert_eq!(tools.active_subagent_count(), MAX_ACTIVE_SUBAGENTS);

    let (ok, overflow) = tools.execute(17, "subagent_spawn", &json!({ "prompt": "task-17" }));
    assert!(!ok);
    assert!(overflow.contains("max_active_subagents"));

    let (ok, list_out) = tools.execute(18, "subagent_list", &json!({}));
    assert!(ok);
    let parsed: serde_json::Value = serde_json::from_str(&list_out)?;
    assert_eq!(parsed["active_subagents"], MAX_ACTIVE_SUBAGENTS);
    assert_eq!(
        parsed["delegations"]
            .as_array()
            .ok_or("missing delegations")?
            .len(),
        MAX_ACTIVE_SUBAGENTS
    );
    Ok(())
}

#[test]
fn runner_uses_ephemeral_key_and_exposes_decision_and_abort() -> TestResult {
    let dir = TempDirGuard::new("runner")?;
    let cfg1 = AgentLoopConfig::for_workspace(dir.path.clone(), "mock");
    let cfg2 = AgentLoopConfig::for_workspace(dir.path.clone(), "mock");

    let runner = AgentLoopRunner::new(StubTransport, cfg1)?;
    assert!(!runner.has_explicit_verifying_key());

    let mut runner2 = AgentLoopRunner::new(StubTransport, cfg2)?.with_verifying_key([0x42; 32])?;
    assert!(runner2.has_explicit_verifying_key());

    let receipt = runner2.evaluate_decision(&DecisionContext {
        round: 0,
        max_rounds: 5,
        stalls: 0,
        max_stalls: 2,
        next_tool: None,
        current_tree_oid: [0x11; 32],
        verified_tree_oid: Some([0x11; 32]),
        verifier_receipt_id: Some("rcpt-1".to_owned()),
        completion_claimed: true,
        policy_denied: false,
        elapsed_ms: 1,
    });
    assert!(matches!(
        receipt.action,
        DecisionAction::HaltSuccess {
            verifier_receipt_id,
            worktree_tree_oid,
        } if verifier_receipt_id == "rcpt-1" && worktree_tree_oid == [0x11; 32]
    ));

    let ctrl = runner2.hard_abort_controller();
    assert_eq!(ctrl.worktree_epoch(), 0);
    Ok(())
}

#[tokio::test]
async fn loopback_stream_events_streams_incrementally_and_cancels() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    let server = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return Err("accept failed");
        };
        let mut req_buf = [0u8; 4096];
        let _ = sock.read(&mut req_buf).await;
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .await
        .map_err(|_| "write head")?;
        sock.write_all(b"data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n")
            .await
            .map_err(|_| "chunk 1")?;
        sock.flush().await.map_err(|_| "flush 1")?;
        tokio::time::sleep(Duration::from_millis(20)).await;
        sock.write_all(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":2}}\n\n",
        )
        .await
        .map_err(|_| "chunk 2")?;
        sock.write_all(b"data: [DONE]\n\n")
            .await
            .map_err(|_| "done")?;
        Ok::<(), &'static str>(())
    });

    let transport = LoopbackProxyTransport::new("127.0.0.1", port)?;
    let cancel = CancelToken::new();
    let mut handle = transport
        .stream_events(
            &AccountHandle("acct-1".to_owned()),
            sample_request(),
            cancel,
        )
        .await?;

    let mut text = String::new();
    let mut saw_usage = false;
    let mut saw_done = false;
    while let Some(ev) = handle.recv().await {
        match ev? {
            StreamEvent::Delta(chunk) => text.push_str(&chunk.text_delta),
            StreamEvent::Usage(u, _) => {
                saw_usage = true;
                assert_eq!(u.input_tokens, 4);
                assert_eq!(u.output_tokens, 2);
            }
            StreamEvent::Done(reason) => {
                saw_done = true;
                assert_eq!(reason, FinishReason::Stop);
                break;
            }
        }
    }
    server.await??;
    assert_eq!(text, "Hello");
    assert!(saw_usage);
    assert!(saw_done);

    // Cancellation path against a quiet server.
    let cancel_listener = TcpListener::bind("127.0.0.1:0").await?;
    let cancel_port = cancel_listener.local_addr()?.port();
    let _cancel_server = tokio::spawn(async move {
        let Ok((mut sock, _)) = cancel_listener.accept().await else {
            return;
        };
        let mut req_buf = [0u8; 4096];
        let _ = sock.read(&mut req_buf).await;
        let _ = sock
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = sock
            .write_all(b"data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n")
            .await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let transport2 = LoopbackProxyTransport::new("127.0.0.1", cancel_port)?;
    let cancel2 = CancelToken::new();
    let mut handle2 = transport2
        .stream_events(
            &AccountHandle("acct-2".to_owned()),
            sample_request(),
            cancel2,
        )
        .await?;

    let first = handle2.recv().await.ok_or("missing first item")??;
    match first {
        StreamEvent::Delta(chunk) => assert_eq!(chunk.text_delta, "first"),
        other => return Err(format!("expected first delta, got {other:?}").into()),
    }
    handle2.cancel();
    let aborted = tokio::time::timeout(Duration::from_secs(1), handle2.recv())
        .await?
        .ok_or("missing cancel event")?;
    assert!(matches!(aborted, Err(LlmError::StreamCancelled)));
    Ok(())
}

type SseServer = tokio::task::JoinHandle<Result<(), &'static str>>;

/// Serves one SSE body over a fresh loopback listener and closes the socket.
async fn serve_sse_once(body: &'static [u8]) -> TestResult<(u16, SseServer)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return Err("accept failed");
        };
        let mut req_buf = [0u8; 4096];
        let _ = sock.read(&mut req_buf).await;
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .await
        .map_err(|_| "write head")?;
        sock.write_all(body).await.map_err(|_| "write body")?;
        Ok::<(), &'static str>(())
    });
    Ok((port, server))
}

/// Drains `stream_events` and returns the text deltas in arrival order.
async fn collect_event_deltas(
    transport: &LoopbackProxyTransport,
    account: &str,
) -> TestResult<Vec<String>> {
    let mut handle = transport
        .stream_events(
            &AccountHandle(account.to_owned()),
            sample_request(),
            CancelToken::new(),
        )
        .await?;
    let mut deltas = Vec::new();
    while let Some(ev) = handle.recv().await {
        match ev? {
            StreamEvent::Delta(chunk) => deltas.push(chunk.text_delta),
            StreamEvent::Usage(..) => {}
            StreamEvent::Done(reason) => {
                assert_eq!(reason, FinishReason::Stop);
                break;
            }
        }
    }
    Ok(deltas)
}

#[tokio::test]
async fn loopback_stream_events_handles_responses_delta() -> TestResult {
    const RESPONSES_BODY: &[u8] =
        b"data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\"}}\n\n\
          data: {\"type\":\"response.output_text.delta\",\"delta\":\"He\"}\n\n\
          data: {\"type\":\"response.output_text.delta\",\"delta\":\"llo\"}\n\n\
          data: [DONE]\n\n";

    // `stream_events` must yield the Responses deltas.
    let (events_port, events_server) = serve_sse_once(RESPONSES_BODY).await?;
    let events_transport = LoopbackProxyTransport::new("127.0.0.1", events_port)?
        .with_protocol(WireProtocol::OpenAiResponses);
    let deltas = collect_event_deltas(&events_transport, "acct-responses-events").await?;
    events_server.await??;
    assert_eq!(deltas, vec!["He".to_owned(), "llo".to_owned()]);

    // Joined `stream_events` deltas must equal the `stream()` text for the same body.
    let (batch_port, batch_server) = serve_sse_once(RESPONSES_BODY).await?;
    let batch_transport = LoopbackProxyTransport::new("127.0.0.1", batch_port)?
        .with_protocol(WireProtocol::OpenAiResponses);
    let (chunks, _usage) = batch_transport
        .stream(
            &AccountHandle("acct-responses-batch".to_owned()),
            sample_request(),
            CancelToken::new(),
        )
        .await?;
    batch_server.await??;
    let batch_text: String = chunks.iter().map(|c| c.text_delta.as_str()).collect();
    assert_eq!(batch_text, "Hello");
    assert_eq!(deltas.concat(), batch_text);

    // The chat dialect keeps its shape.
    const CHAT_BODY: &[u8] = b"data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n\
          data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n\
          data: [DONE]\n\n";
    let (chat_port, chat_server) = serve_sse_once(CHAT_BODY).await?;
    let chat_transport = LoopbackProxyTransport::new("127.0.0.1", chat_port)?;
    let chat_deltas = collect_event_deltas(&chat_transport, "acct-chat").await?;
    chat_server.await??;
    assert_eq!(chat_deltas, vec!["Hel".to_owned(), "lo".to_owned()]);
    Ok(())
}
