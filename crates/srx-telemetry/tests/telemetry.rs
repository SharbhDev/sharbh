#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `srx-telemetry` (`FF-115`, `CMP-17..19`, `TC-19`).

use srx_proto::{ActiveSpanBuckets, AdeSpanEvent, SessionId, SpanBucket};
use srx_telemetry::{
    LocalTelemetryStore, OtlpExportConfig, RING_CAPACITY, RotatingSinkConfig, SarifFinding,
    SarifSeverity, TelemetryError, TelemetrySink, build_sarif_log, export_otlp_batch,
    validate_active_span_buckets,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-tel-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn sample_span(idx: u64, attrs: Vec<(String, String)>) -> AdeSpanEvent {
    AdeSpanEvent {
        trace_id: [0x11u8; 16],
        span_id: idx.to_le_bytes(),
        parent_span_id: None,
        change_id: None,
        session_id: SessionId([0x22u8; 16]),
        bucket: SpanBucket::Llm,
        operation: "chat".to_owned(),
        start_unix_ns: 1_700_000_000_000_000_000 + (idx as i64) * 1_000_000,
        end_unix_ns: 1_700_000_000_050_000_000 + (idx as i64) * 1_000_000,
        status_ok: !idx.is_multiple_of(5),
        dropped_spans_total: 0,
        attrs,
    }
}

#[test]
fn non_blocking_ring_drops_overflow_and_rotates_jsonl() -> Result<(), Box<dyn std::error::Error>> {
    let store = LocalTelemetryStore::new(RING_CAPACITY);
    for i in 0..10_000u64 {
        store
            .emit(&sample_span(i, vec![]))
            .map_err(|e| format!("emit failed: {e}"))?;
    }
    assert_eq!(store.emitted_spans_total(), RING_CAPACITY as u64);
    assert_eq!(store.dropped_spans_total(), 10_000 - RING_CAPACITY as u64);

    let top = store.diag_top();
    assert_eq!(top.buffered_spans, RING_CAPACITY);
    assert_eq!(top.dropped_spans_total, 5_904);
    assert!(!top.rollups.is_empty());

    let dir = temp_dir("rotate")?;
    let cfg = RotatingSinkConfig {
        dir: dir.clone(),
        max_file_bytes: 2_048,
        max_files: 3,
        date_tag: "20261221".to_owned(),
    };
    let written = store.flush_to_jsonl(&cfg)?;
    assert_eq!(written, RING_CAPACITY);

    let count = fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".jsonl"))
        .count();
    assert!(count <= 3);
    assert!(count >= 1);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn scrubs_secrets_pii_prompts_and_spoofed_headers() -> Result<(), Box<dyn std::error::Error>> {
    let gh_tok = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
    let sk_tok = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
    let span = sample_span(
        1,
        vec![
            ("srx.policy_applied".to_owned(), "true".to_owned()),
            ("srx.telemetry_role".to_owned(), "kernel".to_owned()),
            ("gen_ai.prompt".to_owned(), "private user prompt".to_owned()),
            ("provider_name".to_owned(), "openai".to_owned()),
            ("error_type".to_owned(), format!("Bearer {sk_tok}")),
            ("request_model".to_owned(), format!("gpt-5 {gh_tok}")),
            ("note".to_owned(), "contact alice@example.com".to_owned()),
        ],
    );

    // Zero phone-home by default even when caller passes disabled config.
    assert_eq!(
        export_otlp_batch(&OtlpExportConfig::default(), std::slice::from_ref(&span)),
        Err(TelemetryError::OptInRequired)
    );

    let batch = export_otlp_batch(
        &OtlpExportConfig {
            enabled: true,
            endpoint: Some("http://127.0.0.1:4318/v1/traces".to_owned()),
            include_prompt_text: false,
        },
        &[span],
    )?;
    let encoded = serde_json::to_string(&batch)?;
    for secret in [
        gh_tok.as_str(),
        sk_tok.as_str(),
        "private user prompt",
        "alice@example.com",
        "srx.telemetry_role",
    ] {
        assert!(!encoded.contains(secret), "leaked sensitive data: {secret}");
    }
    assert!(encoded.contains("gen_ai.provider.name"));
    assert!(encoded.contains("gen_ai.request.model"));
    assert!(encoded.contains("srx.span.bucket"));
    Ok(())
}

#[test]
fn validates_active_span_buckets_and_sarif_export() -> Result<(), Box<dyn std::error::Error>> {
    let ok_buckets = ActiveSpanBuckets {
        llm_ms: 40,
        remote_compute_ms: 30,
        queue_ms: 10,
        human_wait_ms: 10,
        local_tool_ms: 11,
    };
    assert!(validate_active_span_buckets(&ok_buckets, 100).is_ok());
    assert!(matches!(
        validate_active_span_buckets(&ok_buckets, 99),
        Err(TelemetryError::ActiveSpanBudgetExceeded { .. })
    ));

    let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz0123456789");
    let sarif = build_sarif_log(
        "srx-verify",
        &[SarifFinding {
            rule_id: "SRX001".to_owned(),
            message: format!("found token {fake_gh}"),
            relative_path: "src/lib.rs".to_owned(),
            start_line: 12,
            start_column: 3,
            severity: SarifSeverity::Error,
        }],
    )?;
    let json = serde_json::to_string(&sarif)?;
    assert!(!json.contains(&fake_gh));
    assert!(json.contains("2.1.0"));
    assert!(json.contains("src/lib.rs"));

    assert!(matches!(
        build_sarif_log(
            "srx-verify",
            &[SarifFinding {
                rule_id: "SRX002".to_owned(),
                message: "bad path".to_owned(),
                relative_path: "../etc/passwd".to_owned(),
                start_line: 1,
                start_column: 1,
                severity: SarifSeverity::Warning,
            }],
        ),
        Err(TelemetryError::InvalidPath(_))
    ));
    Ok(())
}

#[test]
fn hardening_multi_bearer_delimited_emails_spoof_trim_and_nofollow_jsonl()
-> Result<(), Box<dyn std::error::Error>> {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signaturevalue12345";
    let sk1 = "tok_first_secret_123";
    let sk2 = "tok_second_secret_456";
    let basic = "dXNlcjpwYXNzMTIzNA==";
    let span = sample_span(
        7,
        vec![
            (" srx.policy_applied ".to_owned(), "true".to_owned()),
            (" gen_ai.prompt\n".to_owned(), "secret prompt".to_owned()),
            (
                "alice@example.com".to_owned(),
                "spiffe://sharbh.local/worker".to_owned(),
            ),
            (
                "multi_auth".to_owned(),
                format!("Bearer {sk1}, Bearer  {sk2}, Basic {basic}, jwt={jwt}"),
            ),
            (
                "emails".to_owned(),
                "a@b.com,c@d.com u=alice@example.com&v=bob@example.com mailto:carol@example.org"
                    .to_owned(),
            ),
        ],
    );
    let batch = export_otlp_batch(
        &OtlpExportConfig {
            enabled: true,
            endpoint: None,
            include_prompt_text: false,
        },
        std::slice::from_ref(&span),
    )?;
    let encoded = serde_json::to_string(&batch)?;
    for forbidden in [
        sk1,
        sk2,
        basic,
        jwt,
        "secret prompt",
        "a@b.com",
        "c@d.com",
        "alice@example.com",
        "bob@example.com",
        "carol@example.org",
    ] {
        assert!(!encoded.contains(forbidden), "leaked: {forbidden}");
    }
    assert!(encoded.contains("spiffe://sharbh.local/worker"));

    // Oversized date_tag rejected.
    let dir = temp_dir("hard-jsonl")?;
    let store = LocalTelemetryStore::new(16);
    store.emit(&span).map_err(|e| format!("emit failed: {e}"))?;
    let bad_cfg = RotatingSinkConfig::new(dir.clone(), "2".repeat(33));
    assert!(matches!(
        store.flush_to_jsonl(&bad_cfg),
        Err(TelemetryError::InvalidConfig(_))
    ));

    // Normal flush writes 0600 file on Unix.
    let cfg = RotatingSinkConfig::new(dir.clone(), "20261221");
    assert_eq!(store.flush_to_jsonl(&cfg)?, 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let log_file = dir.join("spans-20261221-0001.jsonl");
        let mode = fs::metadata(&log_file)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 JSONL mode, got {mode:o}");

        let target = dir.join("keep.txt");
        fs::write(&target, b"keep")?;

        // Symlinked directory rejected before create_dir_all.
        let sym_dir = dir.join("sym-dir");
        let real_sub = dir.join("real-sub");
        fs::create_dir_all(&real_sub)?;
        symlink(&real_sub, &sym_dir)?;
        store
            .emit(&sample_span(8, vec![]))
            .map_err(|e| format!("emit failed: {e}"))?;
        let sym_dir_cfg = RotatingSinkConfig::new(sym_dir, "20261221");
        assert!(matches!(
            store.flush_to_jsonl(&sym_dir_cfg),
            Err(TelemetryError::InvalidPath(_))
        ));

        // Pre-existing symlinked JSONL file rejected without touching target.
        let sym_out = temp_dir("hard-symfile")?;
        let sym_file = sym_out.join("spans-20261221-0001.jsonl");
        symlink(&target, &sym_file)?;
        let sym_file_cfg = RotatingSinkConfig::new(sym_out.clone(), "20261221");
        assert!(matches!(
            store.flush_to_jsonl(&sym_file_cfg),
            Err(TelemetryError::InvalidPath(_))
        ));
        assert_eq!(fs::read(&target)?, b"keep");
        let _ = fs::remove_dir_all(&sym_out);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn flush_one(
    store: &LocalTelemetryStore,
    cfg: &RotatingSinkConfig,
    idx: u64,
    operation: &str,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut span = sample_span(idx, vec![]);
    span.operation = operation.to_owned();
    store.emit(&span).map_err(|e| format!("emit failed: {e}"))?;
    Ok(store.flush_to_jsonl(cfg)?)
}

#[test]
fn restarted_store_keeps_newest_span_after_prune() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("restart-prune")?;
    let cfg = RotatingSinkConfig {
        dir: dir.clone(),
        max_file_bytes: 1,
        max_files: 2,
        date_tag: "20270101".to_owned(),
    };
    let store_a = LocalTelemetryStore::new(16);
    for i in 0..3u64 {
        assert_eq!(flush_one(&store_a, &cfg, i, "chat")?, 1);
    }

    let store_b = LocalTelemetryStore::new(16);
    assert_eq!(flush_one(&store_b, &cfg, 9, "after-restart")?, 1);

    let mut found = false;
    for entry in fs::read_dir(&dir)? {
        if fs::read_to_string(entry?.path())?.contains("after-restart") {
            found = true;
        }
    }
    assert!(found, "newest span lost after restart and prune");
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn restarted_store_appends_to_highest_file_with_room() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("restart-append")?;
    let mut cfg = RotatingSinkConfig {
        dir: dir.clone(),
        max_file_bytes: 1,
        max_files: 4,
        date_tag: "20270101".to_owned(),
    };
    let store_a = LocalTelemetryStore::new(16);
    for i in 0..2u64 {
        assert_eq!(flush_one(&store_a, &cfg, i, "chat")?, 1);
    }
    fs::write(dir.join("spans-20270101-junk.jsonl"), b"")?;

    cfg.max_file_bytes = 64 * 1024;
    let store_b = LocalTelemetryStore::new(16);
    assert_eq!(flush_one(&store_b, &cfg, 9, "after-restart")?, 1);

    let first = fs::read_to_string(dir.join("spans-20270101-0001.jsonl"))?;
    let highest = fs::read_to_string(dir.join("spans-20270101-0002.jsonl"))?;
    assert!(
        !first.contains("after-restart"),
        "span went to the oldest file"
    );
    assert!(
        highest.contains("after-restart"),
        "span not appended to highest file"
    );
    assert_eq!(highest.lines().count(), 2);
    assert!(!dir.join("spans-20270101-0003.jsonl").exists());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn restarted_store_ignores_very_large_seq_files() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("restart-large-seq")?;
    let cfg = RotatingSinkConfig {
        dir: dir.clone(),
        max_file_bytes: 1,
        max_files: 8,
        date_tag: "20270101".to_owned(),
    };
    let store_a = LocalTelemetryStore::new(16);
    for i in 0..2u64 {
        assert_eq!(flush_one(&store_a, &cfg, i, "chat")?, 1);
    }
    let large = [
        dir.join("spans-20270101-2147483648.jsonl"),
        dir.join("spans-20270101-4294967295.jsonl"),
    ];
    for path in &large {
        fs::write(path, b"x\n")?;
    }

    let store_b = LocalTelemetryStore::new(16);
    for i in 0..3u64 {
        assert_eq!(flush_one(&store_b, &cfg, 10 + i, "after-restart")?, 1);
    }

    for path in &large {
        assert_eq!(
            fs::metadata(path)?.len(),
            2,
            "large seq file grew past max_file_bytes"
        );
    }
    for seq in 3..=5 {
        let text = fs::read_to_string(dir.join(format!("spans-20270101-{seq:04}.jsonl")))?;
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("after-restart"));
    }
    assert!(!dir.join("spans-20270101-0006.jsonl").exists());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
