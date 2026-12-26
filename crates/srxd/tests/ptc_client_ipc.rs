#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Live Unix domain socket tests for Client-plane `Code Mode` (`v0.2.0`) RPC opcodes.

#[cfg(unix)]
mod unix_tests {
    use sha2::{Digest, Sha256};
    use srx_proto::ptc::{
        CMD_PTC_CANCEL, CMD_PTC_READ_SPAN, CMD_PTC_ROLLBACK, CMD_PTC_RUN, CMD_PTC_STATUS,
        PtcCancelReq, PtcPreimageEntry, PtcReadSpanRep, PtcReadSpanReq, PtcRollbackRep,
        PtcRollbackReq, PtcRunReq, PtcScriptLimits, PtcStatusRep, PtcStatusReq, TurnRollbackHandle,
    };
    use srx_proto::{ContentDigest, LocalRpcClient, SessionId, SocketPlane, TrustRank};
    use srxd::{DaemonConfig, DaemonRuntime, server::serve_daemon};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::sync::Notify;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srxd-ptc-client-{tag}-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        dir
    }

    fn sha256(bytes: &[u8]) -> ContentDigest {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&Sha256::digest(bytes));
        ContentDigest(arr)
    }

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[tokio::test]
    async fn client_plane_allows_status_cancel_rollback_span_and_denies_run() {
        let state_dir = temp_dir("state");
        let work_dir = temp_dir("work");
        let cas_dir = state_dir.join("cas");
        std::fs::create_dir_all(&cas_dir).unwrap_or_else(|e| panic!("mkdir cas: {e}"));

        // Seed workspace file (modified state) and CAS pre-image (original state).
        let orig = b"original-content\n";
        let modified = b"modified-content\n";
        let pre_digest = sha256(orig);
        let post_digest = sha256(modified);
        std::fs::write(work_dir.join("note.txt"), modified)
            .unwrap_or_else(|e| panic!("write note: {e}"));
        std::fs::write(
            cas_dir.join(format!("ptc-{}.blob", hex_lower(&pre_digest.0))),
            orig,
        )
        .unwrap_or_else(|e| panic!("write preimage blob: {e}"));

        // Seed spilled CAS output blob for CMD_PTC_READ_SPAN.
        let spill_bytes = b"hello world ghp_abcdefghijklmnopqrstuvwxyz1234567890 tail";
        let spill_digest = sha256(spill_bytes);
        std::fs::write(
            cas_dir.join(format!("ptc-{}.blob", hex_lower(&spill_digest.0))),
            spill_bytes,
        )
        .unwrap_or_else(|e| panic!("write spill blob: {e}"));

        let rt = Arc::new(
            DaemonRuntime::open(DaemonConfig::zero_config(
                state_dir.clone(),
                work_dir.clone(),
            ))
            .unwrap_or_else(|e| panic!("open runtime: {e}")),
        );
        let sid = SessionId([0x42; 16]);
        rt.ptc_supervisor().record_spilled_slot(
            sid,
            7,
            3,
            spill_digest,
            spill_bytes.len() as u64,
            TrustRank::ToolOutput,
        );

        let client_sock = rt.client_sock.clone();
        let shutdown = Arc::new(Notify::new());
        let server_task = tokio::spawn(serve_daemon(Arc::clone(&rt), Arc::clone(&shutdown)));

        for _ in 0..40 {
            if client_sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let work_dir_t = work_dir.clone();
        let client_sock_t = client_sock.clone();
        tokio::task::spawn_blocking(move || {
            let mut client = LocalRpcClient::connect(&client_sock_t, SocketPlane::Client)
                .unwrap_or_else(|e| panic!("connect client: {e}"));

            // CMD_PTC_RUN remains Worker/Admin-only.
            let run_req = PtcRunReq {
                exec_id: 1,
                session_id: sid,
                script_utf8: b"return 1;".to_vec(),
                is_codemode_plan_json: false,
                limits: PtcScriptLimits::default(),
                declared_capabilities: Vec::new(),
            };
            let run_body = postcard::to_allocvec(&run_req).unwrap_or_else(|e| panic!("enc: {e}"));
            let run_err = client.call_raw(CMD_PTC_RUN, run_body);
            assert!(
                run_err
                    .err()
                    .is_some_and(|e| e.to_string().contains("unauthorized_plane")),
                "CMD_PTC_RUN must be denied on Client plane"
            );

            // CMD_PTC_STATUS succeeds on Client plane.
            let st_body = postcard::to_allocvec(&PtcStatusReq { exec_id: None })
                .unwrap_or_else(|e| panic!("enc status: {e}"));
            let st_raw = client
                .call_raw(CMD_PTC_STATUS, st_body)
                .unwrap_or_else(|e| panic!("status failed: {e}"));
            let (st_rep, rest): (PtcStatusRep, &[u8]) =
                postcard::take_from_bytes(&st_raw).unwrap_or_else(|e| panic!("dec status: {e}"));
            assert!(rest.is_empty());
            assert!(st_rep.max_workers >= 1);

            // CMD_PTC_CANCEL succeeds on Client plane (returns false when idle).
            let cancel_body = postcard::to_allocvec(&PtcCancelReq {
                exec_id: 99,
                session_id: sid,
            })
            .unwrap_or_else(|e| panic!("enc cancel: {e}"));
            let cancel_raw = client
                .call_raw(CMD_PTC_CANCEL, cancel_body)
                .unwrap_or_else(|e| panic!("cancel failed: {e}"));
            let (cancelled, rest): (bool, &[u8]) =
                postcard::take_from_bytes(&cancel_raw).unwrap_or_else(|e| panic!("dec: {e}"));
            assert!(rest.is_empty());
            assert!(!cancelled);

            // CMD_PTC_ROLLBACK restores note.txt from CAS pre-image.
            let rb_req = PtcRollbackReq {
                handle: TurnRollbackHandle {
                    exec_id: 7,
                    session_id: sid,
                    entries: vec![PtcPreimageEntry {
                        rel_path: "note.txt".to_owned(),
                        pre_digest: Some(pre_digest),
                        post_digest: Some(post_digest),
                    }],
                },
            };
            let rb_body = postcard::to_allocvec(&rb_req).unwrap_or_else(|e| panic!("enc rb: {e}"));
            let rb_raw = client
                .call_raw(CMD_PTC_ROLLBACK, rb_body)
                .unwrap_or_else(|e| panic!("rollback failed: {e}"));
            let (rb_rep, rest): (PtcRollbackRep, &[u8]) =
                postcard::take_from_bytes(&rb_raw).unwrap_or_else(|e| panic!("dec rb: {e}"));
            assert!(rest.is_empty());
            assert_eq!(rb_rep.rolled_back_paths, vec!["note.txt".to_owned()]);
            assert_eq!(
                std::fs::read(work_dir_t.join("note.txt")).ok().as_deref(),
                Some(orig.as_slice())
            );

            // CMD_PTC_READ_SPAN serves bounded scrubbed slices across two offsets.
            let span1_body = postcard::to_allocvec(&PtcReadSpanReq {
                session_id: sid,
                exec_id: 7,
                slot_id: 3,
                offset: 0,
                max_bytes: 12,
            })
            .unwrap_or_else(|e| panic!("enc span1: {e}"));
            let span1_raw = client
                .call_raw(CMD_PTC_READ_SPAN, span1_body)
                .unwrap_or_else(|e| panic!("span1 failed: {e}"));
            let (span1, rest): (PtcReadSpanRep, &[u8]) =
                postcard::take_from_bytes(&span1_raw).unwrap_or_else(|e| panic!("dec span1: {e}"));
            assert!(rest.is_empty());
            assert!(!span1.eof);
            assert_eq!(span1.data_utf8, "hello world ");

            let span2_body = postcard::to_allocvec(&PtcReadSpanReq {
                session_id: sid,
                exec_id: 7,
                slot_id: 3,
                offset: 12,
                max_bytes: 256,
            })
            .unwrap_or_else(|e| panic!("enc span2: {e}"));
            let span2_raw = client
                .call_raw(CMD_PTC_READ_SPAN, span2_body)
                .unwrap_or_else(|e| panic!("span2 failed: {e}"));
            let (span2, rest): (PtcReadSpanRep, &[u8]) =
                postcard::take_from_bytes(&span2_raw).unwrap_or_else(|e| panic!("dec span2: {e}"));
            assert!(rest.is_empty());
            assert!(span2.eof);
            assert!(!span2.data_utf8.contains("ghp_abcdefghijklmnopqrstuvwxyz"));
            assert!(span2.data_utf8.contains("tail"));

            // Wrong session_id and unknown slot_id are rejected.
            let bad_sess_body = postcard::to_allocvec(&PtcReadSpanReq {
                session_id: SessionId([0x99; 16]),
                exec_id: 7,
                slot_id: 3,
                offset: 0,
                max_bytes: 16,
            })
            .unwrap_or_else(|e| panic!("enc bad sess: {e}"));
            assert!(client.call_raw(CMD_PTC_READ_SPAN, bad_sess_body).is_err());

            let bad_slot_body = postcard::to_allocvec(&PtcReadSpanReq {
                session_id: sid,
                exec_id: 7,
                slot_id: 99,
                offset: 0,
                max_bytes: 16,
            })
            .unwrap_or_else(|e| panic!("enc bad slot: {e}"));
            assert!(client.call_raw(CMD_PTC_READ_SPAN, bad_slot_body).is_err());
        })
        .await
        .unwrap_or_else(|e| panic!("client task panicked: {e}"));

        // Audit DB recorded the rollback event.
        let events = rt
            .audit_store_arc()
            .lock()
            .unwrap_or_else(|_| panic!("audit lock poisoned"))
            .recent_events(20, None)
            .unwrap_or_else(|e| panic!("audit read failed: {e}"));
        assert!(
            events
                .iter()
                .any(|ev| ev.payload_jcs.contains("ptc_turn_rollback")
                    && ev.payload_jcs.contains("note.txt"))
        );

        shutdown.notify_waiters();
        let _ = server_task.await;
        let _ = std::fs::remove_dir_all(&state_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
    }
}
