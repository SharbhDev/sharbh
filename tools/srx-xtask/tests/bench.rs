use srx_xtask::bench::{
    BUDGETS_DEFAULT_MAX_SRX_PTY_RSS_MB, BUDGETS_DEFAULT_MAX_SRXD_RSS_MB,
    BUDGETS_DEFAULT_MAX_SRXD_STARTUP_MS, BUDGETS_DEFAULT_RUNS, BUDGETS_SCHEMA_V1, BenchEngine,
    BenchReport, CONFINEMENT_SCHEMA_V1, ConfinementEvalInput, DEFAULT_LLAMA_SERVER_ARGS,
    LANE0_DEFAULT_MAX_IDLE_RSS_MB, LANE0_DEFAULT_MAX_WARM_MS, LANE0_DEFAULT_RUNS, LANE0_SCHEMA_V1,
    check_expected_json, check_semantic_answer, effective_llama_args, evaluate_confinement_report,
    evaluate_lane0_budget, evaluate_parity, evaluate_pass, evaluate_runtime_budgets,
    format_budgets_json, format_confinement_json, format_lane0_json, format_parity_json,
    format_report_json, is_debug_build_path, parse_args, parse_bench_report_json,
    parse_budgets_args, parse_confinement_args, parse_doctor_confinement_json, parse_json,
    parse_lane0_args, parse_macos_time_peak_footprint_mib, parse_macos_time_peak_rss_mib,
    parse_proc_status_vmhwm_mib, parse_proc_vmstat_swap_in_bytes, parse_vm_stat_swap_in_bytes,
    run_local_16gb, synthesize_json_schema, write_budgets_receipt, write_confinement_receipt,
};
use srx_xtask::soak::parse_windows_tasklist_rss_kib;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::thread;

#[test]
fn parses_bench_args_defaults_and_overrides() {
    let root = Path::new("/tmp/repo");
    let cfg = parse_args(
        root,
        &[
            "--endpoint".to_owned(),
            "http://127.0.0.1:8080".to_owned(),
            "--engine".to_owned(),
            "mlx-lm".to_owned(),
            "--duration-secs".to_owned(),
            "60".to_owned(),
            "--no-cargo-check".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("parse_args: {e}"));
    assert_eq!(cfg.engine, BenchEngine::MlxLm);
    assert_eq!(cfg.duration_secs, 60);
    assert!(!cfg.with_cargo_check);
    assert_eq!(cfg.endpoint.as_deref(), Some("http://127.0.0.1:8080"));
    assert!(cfg.srx_llm_bin.is_none());

    let cfg2 = parse_args(
        root,
        &[
            "--model".to_owned(),
            "model.gguf".to_owned(),
            "--engine".to_owned(),
            "srx-llm-local".to_owned(),
            "--srx-llm-bin=/opt/bin/srx-llm".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("parse_args srx-llm-bin: {e}"));
    assert_eq!(
        cfg2.srx_llm_bin.as_deref(),
        Some(Path::new("/opt/bin/srx-llm"))
    );
    assert!(cfg2.calibration_file.is_none());

    let cfg3 = parse_args(
        root,
        &[
            "--model".to_owned(),
            "model.gguf".to_owned(),
            "--calibration-file".to_owned(),
            "/tmp/cal.json".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("parse_args calibration-file: {e}"));
    assert_eq!(
        cfg3.calibration_file.as_deref(),
        Some(Path::new("/tmp/cal.json"))
    );

    let cfg4 = parse_args(
        root,
        &[
            "--model".to_owned(),
            "model.gguf".to_owned(),
            "--calibration-file=/tmp/cal2.json".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("parse_args calibration-file=: {e}"));
    assert_eq!(
        cfg4.calibration_file.as_deref(),
        Some(Path::new("/tmp/cal2.json"))
    );

    let cfg5 = parse_args(
        root,
        &[
            "--model".to_owned(),
            "model.gguf".to_owned(),
            "--erase-slots".to_owned(),
            "--no-probe-cancel".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("parse_args flags: {e}"));
    assert!(cfg5.erase_slots);
    assert_eq!(cfg5.probe_cancel, Some(false));

    let cfg6 = parse_args(
        root,
        &[
            "--model".to_owned(),
            "model.gguf".to_owned(),
            "--probe-cancel".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("parse_args probe-cancel: {e}"));
    assert!(!cfg6.erase_slots);
    assert_eq!(cfg6.probe_cancel, Some(true));
}

#[test]
fn parse_args_accepts_and_normalizes_kv_quant() {
    let root = Path::new("/tmp/repo");
    let def = parse_args(root, &["--model".to_owned(), "m.gguf".to_owned()])
        .unwrap_or_else(|e| panic!("default parse_args: {e}"));
    assert_eq!(def.kv_quant, None);

    let q8 = parse_args(
        root,
        &[
            "--model".to_owned(),
            "m.gguf".to_owned(),
            "--kv-quant".to_owned(),
            "Q8".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("q8 parse_args: {e}"));
    assert_eq!(q8.kv_quant.as_deref(), Some("q8_0"));

    let q4 = parse_args(
        root,
        &[
            "--model".to_owned(),
            "m.gguf".to_owned(),
            "--kv-quant=q4_0".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("q4 parse_args: {e}"));
    assert_eq!(q4.kv_quant.as_deref(), Some("q4_0"));

    let f16 = parse_args(
        root,
        &[
            "--model".to_owned(),
            "m.gguf".to_owned(),
            "--kv-quant".to_owned(),
            "fp16".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("f16 parse_args: {e}"));
    assert_eq!(f16.kv_quant.as_deref(), Some("f16"));

    assert!(
        parse_args(
            root,
            &[
                "--model".to_owned(),
                "m.gguf".to_owned(),
                "--kv-quant".to_owned(),
                "bogus".to_owned(),
            ],
        )
        .is_err()
    );
}

#[test]
fn parses_vm_stat_proc_vmstat_and_macos_time() {
    let vm_stat = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nSwapins: 100.\n";
    assert_eq!(parse_vm_stat_swap_in_bytes(vm_stat), Some(1_638_400));

    let proc_vm = "pgpgin 123\npswpin 50\npswpout 0\n";
    assert_eq!(parse_proc_vmstat_swap_in_bytes(proc_vm), Some(204_800));

    let mac_time = "  1.23 real\n  1048576000  maximum resident set size\n";
    let rss = parse_macos_time_peak_rss_mib(mac_time).unwrap_or(0.0);
    assert!((rss - 1_000.0).abs() < 0.01);

    let proc_status = "Name:\tllama-server\nVmHWM:\t  524288 kB\nVmRSS:\t  123456 kB\n";
    let linux_rss = parse_proc_status_vmhwm_mib(proc_status).unwrap_or(0.0);
    assert!((linux_rss - 512.0).abs() < 0.01);
}

#[test]
fn evaluates_thresholds_and_formats_json_keys() {
    let mut per_intent = BTreeMap::new();
    per_intent.insert("EditPredict".to_owned(), (120.0, 40.0));
    per_intent.insert("Quick".to_owned(), (800.0, 25.0));
    let mut report = BenchReport {
        host_ram_gib: 16,
        duration_secs: 1800,
        peak_rss_mib: Some(4096.0),
        swap_in_mib_per_s_1m_mean_max: 0.5,
        oom_kills: 0,
        ttft_p95_ms: 800.0,
        warm_ttft_p95_ms: Some(120.0),
        prefix_hit_pct: Some(72.5),
        cancel_p95_ms: Some(35.0),
        decode_tok_per_s: 32.0,
        soft_unload_p95_ms: Some(900.0),
        reap_max_ms: Some(1200.0),
        valid_tool_json_pct: 100.0,
        semantic_accuracy_pct: 100.0,
        kv_quant: None,
        kv_cache_mib: None,
        per_intent,
        passed: false,
        peak_footprint_mib: None,
        settings: BTreeMap::new(),
    };
    assert!(evaluate_pass(&report));
    report.passed = true;

    let json = format_report_json(&report);
    for key in [
        "host_ram_gib",
        "duration_secs",
        "peak_rss_mib",
        "swap_in_mib_per_s_1m_mean_max",
        "oom_kills",
        "ttft_p95_ms",
        "warm_ttft_p95_ms",
        "prefix_hit_pct",
        "cancel_p95_ms",
        "decode_tok_per_s",
        "soft_unload_p95_ms",
        "reap_max_ms",
        "valid_tool_json_pct",
        "semantic_accuracy_pct",
        "per_intent",
        "passed",
    ] {
        assert!(json.contains(key), "missing key {key}");
    }
    assert!(parse_json(&json).is_ok());

    report.cancel_p95_ms = Some(50.1);
    assert!(!evaluate_pass(&report));
    report.cancel_p95_ms = Some(50.0);
    assert!(evaluate_pass(&report));

    report.oom_kills = 1;
    assert!(!evaluate_pass(&report));
}

#[test]
fn runs_mock_loopback_endpoint_smoke() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"))
        .port();
    let srv = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = r#"{"choices":[{"message":{"content":"{\"edit\":\"ok\"}"}}],"usage":{"completion_tokens":32}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    let cfg = parse_args(
        Path::new("."),
        &[
            "--endpoint".to_owned(),
            format!("http://127.0.0.1:{port}"),
            "--duration-secs".to_owned(),
            "0".to_owned(),
            "--no-cargo-check".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("parse_args: {e}"));
    let report = run_local_16gb(Path::new("."), &cfg).unwrap_or_else(|e| panic!("run: {e}"));
    let _ = srv.join();
    assert_eq!(report.valid_tool_json_pct, 100.0);
    assert_eq!(report.semantic_accuracy_pct, 100.0);
    assert!(report.peak_rss_mib.is_none());
    assert!(report.reap_max_ms.is_none());
}

#[test]
fn runs_mock_chunked_sse_endpoint_and_tracks_warm_prefix() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
    let port = listener
        .local_addr()
        .unwrap_or_else(|e| panic!("addr: {e}"))
        .port();
    let srv = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = s.write_all(hdr.as_bytes());
            let c1 = "data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"edit\\\":\\\"\"}}]}\n\n";
            let _ = s.write_all(format!("{:x}\r\n{c1}\r\n", c1.len()).as_bytes());
            let _ = s.flush();
            thread::sleep(std::time::Duration::from_millis(25));
            let c2 = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\\\"}\"}}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":4,\"prompt_tokens_details\":{\"cached_tokens\":80}}}\n\ndata: [DONE]\n\n";
            let _ = s.write_all(format!("{:x}\r\n{c2}\r\n0\r\n\r\n", c2.len()).as_bytes());
            let _ = s.flush();
        }
    });

    let cfg = parse_args(
        Path::new("."),
        &[
            "--endpoint".to_owned(),
            format!("http://127.0.0.1:{port}"),
            "--duration-secs".to_owned(),
            "0".to_owned(),
            "--no-cargo-check".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("parse_args: {e}"));
    let report = run_local_16gb(Path::new("."), &cfg).unwrap_or_else(|e| panic!("run: {e}"));
    let _ = srv.join();
    assert_eq!(report.valid_tool_json_pct, 100.0);
    assert_eq!(report.semantic_accuracy_pct, 100.0);
    assert_eq!(report.prefix_hit_pct, Some(80.0));
    assert!(report.warm_ttft_p95_ms.is_some());
    assert!(report.decode_tok_per_s > 0.0);
}

#[test]
fn synthesizes_strict_json_schema() {
    let schema = synthesize_json_schema(&["tool".to_owned(), "path".to_owned()]);
    assert!(parse_json(&schema).is_ok(), "invalid schema JSON: {schema}");
    assert!(schema.contains("\"type\":\"object\""));
    assert!(schema.contains("\"additionalProperties\":false"));
    assert!(schema.contains("\"required\":[\"tool\",\"path\"]"));
}

#[test]
fn round_trips_report_json_and_evaluates_parity_thresholds() {
    let baseline = BenchReport {
        host_ram_gib: 16,
        duration_secs: 1800,
        peak_rss_mib: Some(4000.0),
        swap_in_mib_per_s_1m_mean_max: 0.2,
        oom_kills: 0,
        ttft_p95_ms: 150.0,
        warm_ttft_p95_ms: Some(60.0),
        prefix_hit_pct: Some(80.0),
        cancel_p95_ms: Some(40.0),
        decode_tok_per_s: 40.0,
        soft_unload_p95_ms: Some(500.0),
        reap_max_ms: Some(800.0),
        valid_tool_json_pct: 100.0,
        semantic_accuracy_pct: 98.0,
        kv_quant: Some("q4_0".to_owned()),
        kv_cache_mib: Some(42.5),
        per_intent: BTreeMap::from([("Quick".to_owned(), (150.0, 40.0))]),
        passed: true,
        peak_footprint_mib: None,
        settings: BTreeMap::new(),
    };
    let encoded = format_report_json(&baseline);
    let decoded = parse_bench_report_json(&encoded).unwrap_or_else(|e| panic!("parse report: {e}"));
    assert_eq!(decoded.peak_rss_mib, Some(4000.0));
    assert_eq!(decoded.decode_tok_per_s, 40.0);
    assert_eq!(decoded.valid_tool_json_pct, 100.0);
    assert_eq!(decoded.semantic_accuracy_pct, 98.0);
    assert_eq!(decoded.kv_quant.as_deref(), Some("q4_0"));
    assert_eq!(decoded.kv_cache_mib, Some(42.5));
    assert!(decoded.passed);

    let legacy_json = r#"{"host_ram_gib":16,"duration_secs":1800,"peak_rss_mib":4000.0,"swap_in_mib_per_s_1m_mean_max":0.2,"oom_kills":0,"ttft_p95_ms":150.0,"decode_tok_per_s":40.0,"valid_tool_json_pct":100.0,"semantic_accuracy_pct":98.0,"per_intent":{},"passed":true}"#;
    let legacy =
        parse_bench_report_json(legacy_json).unwrap_or_else(|e| panic!("parse legacy report: {e}"));
    assert_eq!(legacy.kv_quant, None);
    assert_eq!(legacy.kv_cache_mib, None);

    let mut cand = baseline.clone();
    cand.decode_tok_per_s = 34.0; // 0.85x
    cand.peak_rss_mib = Some(4200.0); // 1.05x
    let ok = evaluate_parity(&cand, &baseline);
    assert!(ok.passed, "expected parity pass, got {:?}", ok.failures);
    assert_eq!(ok.candidate_kv_cache_mib, Some(42.5));
    let p_json = format_parity_json(&ok);
    assert!(parse_json(&p_json).is_ok(), "invalid parity JSON: {p_json}");
    assert!(p_json.contains("\"candidate_kv_cache_mib\":42.50"));
    assert!(p_json.contains("\"passed\":true"));

    // Decode ratio < 0.85 fails.
    let mut bad = cand.clone();
    bad.decode_tok_per_s = 33.9;
    assert!(!evaluate_parity(&bad, &baseline).passed);

    // RSS ratio > 1.05 fails.
    let mut bad = cand.clone();
    bad.peak_rss_mib = Some(4201.0);
    assert!(!evaluate_parity(&bad, &baseline).passed);

    // Missing peak_rss_mib fails closed.
    let mut bad = cand.clone();
    bad.peak_rss_mib = None;
    assert!(!evaluate_parity(&bad, &baseline).passed);

    // valid_tool_json_pct < 99.5 fails.
    let mut bad = cand.clone();
    bad.valid_tool_json_pct = 99.4;
    assert!(!evaluate_parity(&bad, &baseline).passed);

    // semantic_accuracy_pct < 95.0 fails.
    let mut bad = cand.clone();
    bad.semantic_accuracy_pct = 94.9;
    assert!(!evaluate_parity(&bad, &baseline).passed);

    // oom_kills > 0 fails.
    let mut bad = cand;
    bad.oom_kills = 1;
    assert!(!evaluate_parity(&bad, &baseline).passed);
}

#[test]
fn soak_harness_evaluates_slopes_audit_chain_and_surface_coverage() {
    use srx_xtask::soak::{
        SoakBudget, SoakCycleSample, SoakMode, compute_linear_slope, evaluate_soak_samples,
        format_soak_report_json, parse_lsof_fd_count, parse_proc_status_vmrss_kib, parse_soak_args,
    };

    assert_eq!(compute_linear_slope(&[]), 0.0);
    assert_eq!(compute_linear_slope(&[(0.0, 10.0)]), 0.0);
    assert!((compute_linear_slope(&[(0.0, 10.0), (1.0, 12.0), (2.0, 14.0)]) - 2.0).abs() < 1e-9);

    let healthy: Vec<SoakCycleSample> = (0u32..6u32)
        .map(|cycle| SoakCycleSample {
            cycle,
            elapsed_secs: u64::from(cycle),
            rss_kib: 40_960 + u64::from(cycle % 2) * 32,
            open_fds: Some(18),
            audit_chain_rows: u64::from(cycle) + 1,
            audit_chain_ok: true,
            daemon_ops: 3,
            pty_ops: 24,
            agent_ops: 20,
            collab_ops: 16,
            surface_rss_kib: [8_192, 12_288 + u64::from(cycle % 2) * 16, 16_384],
            surface_open_fds: [Some(9), Some(11), Some(14)],
        })
        .collect();
    let budget_72h = SoakBudget::for_mode(SoakMode::Soak72h);
    let ok = evaluate_soak_samples(SoakMode::Soak72h, &healthy, &budget_72h);
    assert!(
        ok.passed,
        "expected healthy soak pass, got {:?}",
        ok.failures
    );
    assert_eq!(ok.final_audit_rows, 6);
    assert!(ok.all_audit_chains_valid);
    let encoded = format_soak_report_json(&ok);
    assert!(parse_json(&encoded).is_ok(), "invalid soak JSON: {encoded}");
    assert!(encoded.contains("\"profile\":null"), "{encoded}");
    let mut measured = ok.clone();
    measured.profile = Some("release");
    let encoded_release = format_soak_report_json(&measured);
    assert!(
        parse_json(&encoded_release).is_ok(),
        "invalid soak JSON: {encoded_release}"
    );
    assert!(
        encoded_release.contains("\"profile\":\"release\""),
        "{encoded_release}"
    );
    assert!(encoded.contains("\"schema\":\"sharbh.soak/v1\""));
    assert!(encoded.contains("\"passed\":true"));

    // Injected RSS leak fails closed.
    let mut rss_leak = healthy.clone();
    for (i, s) in rss_leak.iter_mut().enumerate() {
        s.rss_kib = 40_960 + (i as u64) * 512;
    }
    let rss_fail = evaluate_soak_samples(SoakMode::Soak72h, &rss_leak, &budget_72h);
    assert!(!rss_fail.passed);
    assert!(
        rss_fail
            .failures
            .iter()
            .any(|f| f.contains("rss_slope_kib_per_cycle"))
    );

    // Injected FD leak fails closed.
    let mut fd_leak = healthy.clone();
    for (i, s) in fd_leak.iter_mut().enumerate() {
        s.open_fds = Some(18 + i as u64);
    }
    let fd_fail = evaluate_soak_samples(SoakMode::Soak72h, &fd_leak, &budget_72h);
    assert!(!fd_fail.passed);
    assert!(
        fd_fail
            .failures
            .iter()
            .any(|f| f.contains("fd_slope_per_cycle"))
    );

    // Injected audit hash-chain break fails closed.
    let mut bad_audit = healthy.clone();
    bad_audit[3].audit_chain_ok = false;
    let audit_fail = evaluate_soak_samples(
        SoakMode::Smoke,
        &bad_audit,
        &SoakBudget::for_mode(SoakMode::Smoke),
    );
    assert!(!audit_fail.passed);
    assert!(audit_fail.failures.iter().any(|f| f.contains("hash-chain")));

    // Non-monotonic audit_chain_rows drop fails closed.
    let mut regressed = healthy.clone();
    regressed[4].audit_chain_rows = 2;
    let reg_fail = evaluate_soak_samples(
        SoakMode::Smoke,
        &regressed,
        &SoakBudget::for_mode(SoakMode::Smoke),
    );
    assert!(!reg_fail.passed);
    assert!(
        reg_fail
            .failures
            .iter()
            .any(|f| f.contains("audit_chain_rows decreased"))
    );

    // Missing surface ops fails closed.
    let mut missing_collab = healthy.clone();
    for s in &mut missing_collab {
        s.collab_ops = 0;
    }
    let miss_fail = evaluate_soak_samples(
        SoakMode::Smoke,
        &missing_collab,
        &SoakBudget::for_mode(SoakMode::Smoke),
    );
    assert!(!miss_fail.passed);
    assert!(
        miss_fail
            .failures
            .iter()
            .any(|f| f.contains("srx-collab produced 0 ops"))
    );

    // Peak RSS breach fails closed.
    let mut high_peak = healthy;
    high_peak[2].rss_kib = 300 * 1024;
    let peak_fail = evaluate_soak_samples(
        SoakMode::Smoke,
        &high_peak,
        &SoakBudget::for_mode(SoakMode::Smoke),
    );
    assert!(!peak_fail.passed);
    assert!(
        peak_fail
            .failures
            .iter()
            .any(|f| f.contains("peak_rss_mib"))
    );

    // CLI parsing for smoke and soak-72h defaults + invalid inputs.
    let smoke_cfg = parse_soak_args(&["--mode".to_owned(), "smoke".to_owned()])
        .unwrap_or_else(|e| panic!("parse smoke: {e}"));
    assert_eq!(smoke_cfg.mode, SoakMode::Smoke);
    assert_eq!(smoke_cfg.cycles, 6);
    assert_eq!(smoke_cfg.duration_secs, 0);

    let full_cfg = parse_soak_args(&[
        "--mode=72h".to_owned(),
        "--cycles".to_owned(),
        "1200".to_owned(),
    ])
    .unwrap_or_else(|e| panic!("parse 72h: {e}"));
    assert_eq!(full_cfg.mode, SoakMode::Soak72h);
    assert_eq!(full_cfg.duration_secs, 72 * 3_600);
    assert_eq!(full_cfg.cycles, 1200);
    assert!(parse_soak_args(&["--cycles".to_owned(), "1".to_owned()]).is_err());
    assert!(parse_soak_args(&["--bogus".to_owned()]).is_err());

    // Build profile: release by default, debug on request.
    assert!(smoke_cfg.release);
    assert!(full_cfg.release);
    let dbg = parse_soak_args(&["--profile".to_owned(), "debug".to_owned()])
        .unwrap_or_else(|e| panic!("parse --profile debug: {e}"));
    assert!(!dbg.release);
    let rel = parse_soak_args(&["--profile=release".to_owned()])
        .unwrap_or_else(|e| panic!("parse --profile=release: {e}"));
    assert!(rel.release);
    assert!(parse_soak_args(&["--profile".to_owned(), "fast".to_owned()]).is_err());
    let dbg_eq = parse_soak_args(&["--profile=debug".to_owned()])
        .unwrap_or_else(|e| panic!("parse --profile=debug: {e}"));
    assert!(!dbg_eq.release);
    assert!(parse_soak_args(&["--profile=".to_owned()]).is_err());
    assert!(parse_soak_args(&["--profile".to_owned()]).is_err());

    // Process metrics parsers.
    assert_eq!(
        parse_proc_status_vmrss_kib("Name:\tsrxd\nVmRSS:\t  42168 kB\n"),
        Some(42_168)
    );
    assert_eq!(parse_proc_status_vmrss_kib("Name:\tsrxd\n"), None);
    assert_eq!(parse_lsof_fd_count("p1234\nf0\nf1\nf2\nf3\n"), 4);
}

#[test]
fn isolated_soak_target_dir_creates_and_cleans_up() {
    let tmp = std::env::temp_dir().join(format!("srx-soak-iso-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let created_path = {
        let iso = srx_xtask::bench::IsolatedSoakTargetDir::create(&tmp)
            .unwrap_or_else(|e| panic!("create iso target: {e}"));
        let p = iso.path().to_path_buf();
        assert!(p.is_dir(), "expected isolated dir to exist");
        assert!(
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("bench-soak-check-")),
            "unexpected dir name: {}",
            p.display()
        );
        p
    };
    assert!(
        !created_path.exists(),
        "expected isolated dir cleaned up on Drop"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

fn keys(k: &[&str]) -> Vec<String> {
    k.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn semantic_check_rejects_wrong_values_that_contain_the_expected_text() {
    // Each of these passed the old substring check.
    let wrong: [(&str, &str, &[&str]); 7] = [
        (r#"{"edit":"broken"}"#, "ok", &["edit"]),
        (r#"{"edit":"token"}"#, "ok", &["edit"]),
        (r#"{"edit":"not ok"}"#, "ok", &["edit"]),
        (
            r#"{"tool":"unread_file","path":"Cargo.toml"}"#,
            "read_file",
            &["tool", "path"],
        ),
        (
            r#"{"tool":"read_file_and_delete","path":"Cargo.toml"}"#,
            "read_file",
            &["tool", "path"],
        ),
        (
            r#"{"status":"unclean","summary":"verified"}"#,
            "clean",
            &["status", "summary"],
        ),
        (r#"{"answer":"17"}"#, "7", &["answer"]),
    ];
    for (reply, expected, k) in wrong {
        assert!(
            !check_semantic_answer(reply, &keys(k), Some(expected)),
            "accepted wrong reply {reply}"
        );
    }
    // Not JSON, or the answer in the wrong key.
    assert!(!check_semantic_answer(
        "The answer is ok.",
        &keys(&["edit"]),
        Some("ok")
    ));
    assert!(!check_semantic_answer(
        r#"{"tool":"x","path":"read_file"}"#,
        &keys(&["tool", "path"]),
        Some("read_file")
    ));
}

#[test]
fn semantic_check_accepts_the_expected_value() {
    assert!(check_semantic_answer(
        r#"{"edit":"ok"}"#,
        &keys(&["edit"]),
        Some("ok")
    ));
    assert!(check_semantic_answer(
        r#" { "edit" : " OK " } "#,
        &keys(&["edit"]),
        Some("ok")
    ));
    assert!(check_semantic_answer(
        r#"{"tool":"read_file","path":"Cargo.toml"}"#,
        &keys(&["tool", "path"]),
        Some("read_file")
    ));
    assert!(check_semantic_answer(
        r#"{"answer":3}"#,
        &keys(&["answer"]),
        Some("3")
    ));
    assert!(check_semantic_answer(
        r#"{"answer":"-7"}"#,
        &keys(&["answer"]),
        Some("-7")
    ));
    assert!(check_semantic_answer(
        r#"{"x":"1","y":"clean"}"#,
        &[],
        Some("clean")
    ));
    assert!(check_semantic_answer("anything", &keys(&["edit"]), None));
}

#[test]
fn defaults_to_release_worker_and_matched_llama_flags() {
    let cfg = parse_args(
        Path::new("/tmp/repo"),
        &["--model".to_owned(), "m.gguf".to_owned()],
    )
    .unwrap_or_else(|e| panic!("parse_args: {e}"));
    assert_eq!(
        cfg.worker_bin,
        Path::new("/tmp/repo/target/local-infer/release/srx-llm-local")
    );
    assert!(!is_debug_build_path(&cfg.worker_bin));
    assert!(!cfg.allow_debug_build);
    let args = effective_llama_args(&cfg);
    assert_eq!(
        args,
        DEFAULT_LLAMA_SERVER_ARGS
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<_>>()
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--ctx-size" && w[1] == "16384")
    );

    let cfg2 = parse_args(
        Path::new("/tmp/repo"),
        &[
            "--model".to_owned(),
            "m.gguf".to_owned(),
            "--llama-args".to_owned(),
            "-c 4096  -np 1".to_owned(),
            "--allow-debug-build".to_owned(),
        ],
    )
    .unwrap_or_else(|e| panic!("parse_args: {e}"));
    assert_eq!(effective_llama_args(&cfg2), vec!["-c", "4096", "-np", "1"]);
    assert!(cfg2.allow_debug_build);

    let cfg3 = parse_args(
        Path::new("/tmp/repo"),
        &["--model=m.gguf".to_owned(), "--llama-args=".to_owned()],
    )
    .unwrap_or_else(|e| panic!("parse_args: {e}"));
    assert!(effective_llama_args(&cfg3).is_empty());
}

#[test]
fn detects_debug_build_paths() {
    assert!(is_debug_build_path(Path::new(
        "target/local-infer/debug/srx-llm-local"
    )));
    assert!(is_debug_build_path(Path::new("/x/target/debug/srx-llm")));
    assert!(!is_debug_build_path(Path::new(
        "target/release/srx-llm-local"
    )));
    assert!(!is_debug_build_path(Path::new(
        "/opt/debugger/srx-llm-local"
    )));
}

#[test]
fn parses_macos_time_peak_footprint() {
    let text = "        1.00 real\n  2260631552  maximum resident set size\n  1083181432  peak memory footprint\n";
    let fp = parse_macos_time_peak_footprint_mib(text).unwrap_or_else(|| panic!("footprint"));
    assert!((fp - 1033.0).abs() < 0.1, "{fp}");
    assert!(parse_macos_time_peak_footprint_mib("no data").is_none());
}

fn report_with(rss: f64, footprint: f64, settings: &[(&str, &str)]) -> BenchReport {
    BenchReport {
        peak_rss_mib: Some(rss),
        decode_tok_per_s: 100.0,
        valid_tool_json_pct: 100.0,
        semantic_accuracy_pct: 100.0,
        peak_footprint_mib: Some(footprint),
        settings: settings
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        ..BenchReport::default()
    }
}

#[test]
fn report_round_trips_footprint_and_settings() {
    let r = report_with(
        1566.0,
        1702.5,
        &[("engine", "srx-llm-local"), ("max_tokens", "256")],
    );
    let decoded =
        parse_bench_report_json(&format_report_json(&r)).unwrap_or_else(|e| panic!("parse: {e}"));
    assert_eq!(decoded.peak_footprint_mib, Some(1702.5));
    assert_eq!(decoded.settings, r.settings);
}

#[test]
fn parity_reports_footprint_ratio_and_settings_mismatch() {
    let cand = report_with(
        1566.0,
        1702.0,
        &[
            ("max_tokens", "256"),
            ("corpus", "builtin"),
            ("corpus_items", "5"),
            ("background_cargo_check", "false"),
            ("worker_profile", "release"),
        ],
    );
    let same = report_with(
        1695.0,
        577.0,
        &[
            ("max_tokens", "256"),
            ("corpus", "builtin"),
            ("corpus_items", "5"),
            ("background_cargo_check", "false"),
        ],
    );
    let p = evaluate_parity(&cand, &same);
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    assert!(
        p.footprint_ratio
            .is_some_and(|r| (r - 1702.0 / 577.0).abs() < 1e-9)
    );
    assert!(format_parity_json(&p).contains("\"warnings\":[]"));

    let diff = report_with(
        1695.0,
        577.0,
        &[
            ("max_tokens", "128"),
            ("corpus", "builtin"),
            ("corpus_items", "5"),
            ("background_cargo_check", "false"),
        ],
    );
    let p2 = evaluate_parity(&cand, &diff);
    assert_eq!(
        p2.warnings,
        vec!["max_tokens differs: candidate 256 vs baseline 128".to_owned()]
    );

    let p3 = evaluate_parity(&cand, &report_with(1695.0, 577.0, &[]));
    assert_eq!(p3.warnings.len(), 1);
}

#[test]
fn expected_json_checks_every_key() {
    let gold: BTreeMap<String, String> = [("tool", "read_file"), ("path", "Cargo.toml")]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    // The first key alone is right, so the answer check passes; the full check must still fail.
    let wrong_path = r#"{"tool":"read_file","path":"/etc/passwd"}"#;
    assert!(check_semantic_answer(
        wrong_path,
        &keys(&["tool", "path"]),
        Some("read_file")
    ));
    assert!(!check_expected_json(wrong_path, &gold));
    assert!(!check_expected_json(r#"{"tool":"read_file"}"#, &gold));
    assert!(!check_expected_json("not json", &gold));
    assert!(check_expected_json(
        r#"{"tool":"read_file","path":" cargo.TOML "}"#,
        &gold
    ));
}

#[test]
fn default_llama_flags_keep_the_host_prompt_cache() {
    // `--cache-ram 0` with unified KV dropped the llama-server prefix-hit rate from ~90% to ~40%.
    assert!(!DEFAULT_LLAMA_SERVER_ARGS.contains(&"--cache-ram"));
    assert_eq!(
        DEFAULT_LLAMA_SERVER_ARGS.join(" "),
        "--ctx-size 16384 --parallel 2 --kv-unified"
    );
}

#[test]
fn parity_warns_when_llama_flags_are_not_matched() {
    let base = [
        ("max_tokens", "256"),
        ("corpus", "builtin"),
        ("corpus_items", "5"),
        ("background_cargo_check", "false"),
    ];
    let with = |extra: &[(&str, &str)]| {
        let mut s: Vec<(&str, &str)> = base.to_vec();
        s.extend_from_slice(extra);
        report_with(1600.0, 1700.0, &s)
    };
    let srx = with(&[("engine", "srx-llm-local"), ("worker_profile", "release")]);
    let matched = DEFAULT_LLAMA_SERVER_ARGS.join(" ");
    let ok = with(&[("engine", "llama-server"), ("server_args", &matched)]);
    assert!(evaluate_parity(&srx, &ok).warnings.is_empty());

    let defaults = with(&[("engine", "llama-server"), ("server_args", "")]);
    let w = evaluate_parity(&srx, &defaults).warnings;
    assert_eq!(w.len(), 1);
    assert!(
        w[0].starts_with("baseline llama-server flags differ from the matched defaults"),
        "{w:?}"
    );

    let external = with(&[
        ("engine", "llama-server"),
        ("server_args", "external endpoint (flags unknown)"),
    ]);
    assert_eq!(
        evaluate_parity(&srx, &external).warnings,
        vec!["baseline llama-server flags are unknown (external endpoint)".to_owned()]
    );
}

#[test]
fn soak_harness_checks_each_long_lived_surface() {
    use srx_xtask::soak::{
        SOAK_SURFACES, SoakBudget, SoakCycleSample, SoakMode, evaluate_soak_samples,
        format_soak_report_json,
    };

    let budget = SoakBudget::for_mode(SoakMode::Soak72h);
    let healthy: Vec<SoakCycleSample> = (0u32..200u32)
        .map(|cycle| SoakCycleSample {
            cycle,
            elapsed_secs: u64::from(cycle),
            rss_kib: 40_960,
            open_fds: Some(18),
            audit_chain_rows: u64::from(cycle) + 1,
            audit_chain_ok: true,
            daemon_ops: 3,
            pty_ops: 24,
            agent_ops: 20,
            collab_ops: 16,
            surface_rss_kib: [8_192, 12_288, 16_384],
            surface_open_fds: [Some(9), Some(11), Some(14)],
        })
        .collect();
    let ok = evaluate_soak_samples(SoakMode::Soak72h, &healthy, &budget);
    assert!(ok.passed, "{:?}", ok.failures);
    assert_eq!(ok.surfaces.len(), 3);
    assert_eq!(ok.surfaces[0].name, SOAK_SURFACES[0]);
    let encoded = format_soak_report_json(&ok);
    assert!(parse_json(&encoded).is_ok(), "invalid soak JSON: {encoded}");
    assert!(
        encoded.contains("\"surfaces\":[{\"name\":\"srx-pty\""),
        "{encoded}"
    );

    // A 64 KiB/cycle leak in one surface fails the 72 h budget for that surface only; srxd stays flat.
    for (idx, name) in SOAK_SURFACES.iter().enumerate() {
        let mut leak = healthy.clone();
        for s in &mut leak {
            s.surface_rss_kib[idx] += u64::from(s.cycle) * 64;
        }
        let r = evaluate_soak_samples(SoakMode::Soak72h, &leak, &budget);
        assert!(!r.passed);
        assert_eq!(r.failures.len(), 1, "{:?}", r.failures);
        assert!(
            r.failures[0].starts_with(&format!("{name} rss_slope_kib_per_cycle")),
            "{:?}",
            r.failures
        );
    }

    // An FD leak in one surface fails.
    let mut fd_leak = healthy.clone();
    for s in &mut fd_leak {
        s.surface_open_fds[1] = Some(11 + u64::from(s.cycle));
    }
    let r = evaluate_soak_samples(SoakMode::Soak72h, &fd_leak, &budget);
    assert!(
        r.failures
            .iter()
            .any(|f| f.starts_with("srx-agent fd_slope_per_cycle")),
        "{:?}",
        r.failures
    );

    // A surface without RSS samples fails closed.
    let mut unsampled = healthy.clone();
    unsampled[5].surface_rss_kib[2] = 0;
    let r = evaluate_soak_samples(SoakMode::Soak72h, &unsampled, &budget);
    assert!(
        r.failures
            .iter()
            .any(|f| f == "srx-collab RSS was not sampled in every cycle"),
        "{:?}",
        r.failures
    );
}

#[test]
fn parse_lane0_args_accepts_all_forms_and_rejects_bad_inputs() {
    let empty: Vec<String> = Vec::new();
    let defaults = parse_lane0_args(&empty).unwrap_or_else(|e| panic!("defaults: {e}"));
    assert!(!defaults.release);
    assert!(!defaults.skip_build);
    assert!(defaults.bin_dir.is_none());
    assert_eq!(defaults.runs, LANE0_DEFAULT_RUNS);
    assert_eq!(defaults.max_warm_ms, LANE0_DEFAULT_MAX_WARM_MS);
    assert_eq!(defaults.max_idle_rss_mb, LANE0_DEFAULT_MAX_IDLE_RSS_MB);
    assert!(defaults.out_path.is_none());
    assert!(!defaults.as_json);

    let vec_of = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let spaced = parse_lane0_args(&vec_of(&[
        "--release",
        "--skip-build",
        "--bin-dir",
        "target/release",
        "--runs",
        "7",
        "--max-warm-ms",
        "180",
        "--max-idle-rss-mb",
        "35.5",
        "--out",
        "lane0.json",
        "--json",
    ]))
    .unwrap_or_else(|e| panic!("spaced: {e}"));
    assert!(spaced.release);
    assert!(spaced.skip_build);
    assert_eq!(spaced.bin_dir.as_deref(), Some(Path::new("target/release")));
    assert_eq!(spaced.runs, 7);
    assert_eq!(spaced.max_warm_ms, 180);
    assert!((spaced.max_idle_rss_mb - 35.5).abs() < f64::EPSILON);
    assert_eq!(spaced.out_path.as_deref(), Some(Path::new("lane0.json")));
    assert!(spaced.as_json);

    let eq_form = parse_lane0_args(&vec_of(&[
        "--bin-dir=dist/bin",
        "--runs=3",
        "--max-warm-ms=150",
        "--max-idle-rss-mb=30",
        "--out=out.json",
    ]))
    .unwrap_or_else(|e| panic!("eq_form: {e}"));
    assert_eq!(eq_form.bin_dir.as_deref(), Some(Path::new("dist/bin")));
    assert_eq!(eq_form.runs, 3);
    assert_eq!(eq_form.max_warm_ms, 150);
    assert!((eq_form.max_idle_rss_mb - 30.0).abs() < f64::EPSILON);
    assert_eq!(eq_form.out_path.as_deref(), Some(Path::new("out.json")));

    for bad in [
        &["--runs", "0"][..],
        &["--runs", "51"][..],
        &["--max-warm-ms", "0"][..],
        &["--max-idle-rss-mb", "0"][..],
        &["--max-idle-rss-mb", "NaN"][..],
        &["--bin-dir="][..],
        &["--out"][..],
        &["--unknown"][..],
    ] {
        assert!(
            parse_lane0_args(&vec_of(bad)).is_err(),
            "expected error for {bad:?}"
        );
    }
}

#[test]
fn evaluate_lane0_budget_enforces_warm_latency_idle_rss_and_cache_hits() {
    let ok = evaluate_lane0_budget(
        "target/release/srx-verify".to_owned(),
        42.5,
        vec![12.0, 14.0, 15.0, 13.0, 16.0],
        5,
        Some(12_000),
        200,
        40.0,
    );
    assert!(ok.passed, "{:?}", ok.failures);
    assert_eq!(ok.schema, LANE0_SCHEMA_V1);
    assert_eq!(ok.warm_median_ms, 14.0);
    assert_eq!(ok.warm_p95_ms, 16.0);
    let json = format_lane0_json(&ok);
    assert!(parse_json(&json).is_ok(), "invalid lane0 JSON: {json}");
    assert!(json.contains(LANE0_SCHEMA_V1), "{json}");

    let slow = evaluate_lane0_budget(
        "bin".to_owned(),
        50.0,
        vec![100.0, 150.0, 180.0, 190.0, 200.0],
        5,
        Some(12_000),
        200,
        40.0,
    );
    assert!(!slow.passed);
    assert!(
        slow.failures.iter().any(|f| f.contains("p95 latency")),
        "{:?}",
        slow.failures
    );

    let heavy = evaluate_lane0_budget(
        "bin".to_owned(),
        50.0,
        vec![10.0, 12.0],
        2,
        Some(40_000),
        200,
        40.0,
    );
    assert!(!heavy.passed);
    assert!(
        heavy.failures.iter().any(|f| f.contains("idle RSS")),
        "{:?}",
        heavy.failures
    );

    let unsampled =
        evaluate_lane0_budget("bin".to_owned(), 50.0, vec![10.0, 12.0], 2, None, 200, 40.0);
    assert!(!unsampled.passed);
    assert!(
        unsampled
            .failures
            .iter()
            .any(|f| f.contains("could not be sampled")),
        "{:?}",
        unsampled.failures
    );

    let zero_rss = evaluate_lane0_budget(
        "bin".to_owned(),
        50.0,
        vec![10.0, 12.0],
        2,
        Some(0),
        200,
        40.0,
    );
    assert!(!zero_rss.passed);

    let cache_miss = evaluate_lane0_budget(
        "bin".to_owned(),
        50.0,
        vec![10.0, 12.0, 11.0],
        2,
        Some(8_000),
        200,
        40.0,
    );
    assert!(!cache_miss.passed);
    assert!(
        cache_miss
            .failures
            .iter()
            .any(|f| f.contains("missed SqliteVerifyCache")),
        "{:?}",
        cache_miss.failures
    );
}

#[test]
fn parse_windows_tasklist_rss_kib_handles_csv_locales_and_rejects_errors() {
    assert_eq!(
        parse_windows_tasklist_rss_kib(
            "\"srx-verify.exe\",\"1234\",\"Console\",\"1\",\"12,340 K\"\r\n"
        ),
        Some(12_340)
    );
    assert_eq!(
        parse_windows_tasklist_rss_kib(
            "\"srx-verify.exe\",\"1234\",\"Console\",\"1\",\"12.340 KiB\"\n"
        ),
        Some(12_340)
    );
    assert_eq!(
        parse_windows_tasklist_rss_kib(
            "\"srx-verify.exe\",\"1234\",\"Console\",\"1\",\"12\u{00A0}340 KB\"\n"
        ),
        Some(12_340)
    );
    assert_eq!(
        parse_windows_tasklist_rss_kib(
            "INFO: No tasks are running which match the specified criteria.\r\n"
        ),
        None
    );
    assert_eq!(parse_windows_tasklist_rss_kib(""), None);
    assert_eq!(
        parse_windows_tasklist_rss_kib("\"srx-verify.exe\",\"1234\",\"Console\",\"1\",\"0 K\"\n"),
        None
    );
}

#[test]
fn budgets_arg_parser_validates_flags_and_bounds() {
    let empty: Vec<String> = Vec::new();
    let defaults = parse_budgets_args(&empty).unwrap_or_else(|e| panic!("defaults: {e}"));
    assert!(!defaults.release);
    assert!(!defaults.skip_build);
    assert!(defaults.bin_dir.is_none());
    assert_eq!(defaults.runs, BUDGETS_DEFAULT_RUNS);
    assert_eq!(
        defaults.max_srxd_startup_ms,
        BUDGETS_DEFAULT_MAX_SRXD_STARTUP_MS
    );
    assert_eq!(defaults.max_srxd_rss_mb, BUDGETS_DEFAULT_MAX_SRXD_RSS_MB);
    assert_eq!(
        defaults.max_srx_pty_rss_mb,
        BUDGETS_DEFAULT_MAX_SRX_PTY_RSS_MB
    );
    assert!(defaults.out_path.is_none());
    assert!(!defaults.as_json);

    let vec_of = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let custom = parse_budgets_args(&vec_of(&[
        "--release",
        "--skip-build",
        "--bin-dir=target/release",
        "--runs=7",
        "--max-srxd-startup-ms=140",
        "--max-srxd-rss-mb=45.5",
        "--max-srx-pty-rss-mb=12.5",
        "--out=budgets.json",
        "--json",
    ]))
    .unwrap_or_else(|e| panic!("custom: {e}"));
    assert!(custom.release);
    assert!(custom.skip_build);
    assert_eq!(custom.bin_dir.as_deref(), Some(Path::new("target/release")));
    assert_eq!(custom.runs, 7);
    assert_eq!(custom.max_srxd_startup_ms, 140);
    assert!((custom.max_srxd_rss_mb - 45.5).abs() < f64::EPSILON);
    assert!((custom.max_srx_pty_rss_mb - 12.5).abs() < f64::EPSILON);
    assert_eq!(custom.out_path.as_deref(), Some(Path::new("budgets.json")));
    assert!(custom.as_json);

    for bad in [
        &["--runs", "0"][..],
        &["--runs", "51"][..],
        &["--max-srxd-startup-ms", "0"][..],
        &["--max-srxd-rss-mb", "0"][..],
        &["--max-srx-pty-rss-mb", "NaN"][..],
        &["--bin-dir="][..],
        &["--out"][..],
        &["--unknown"][..],
    ] {
        assert!(
            parse_budgets_args(&vec_of(bad)).is_err(),
            "expected error for {bad:?}"
        );
    }
}

#[test]
fn budgets_evaluator_enforces_startup_and_rss_ceilings_and_fails_closed() {
    let ok = evaluate_runtime_budgets(
        "target/release/srxd".to_owned(),
        "target/release/srx-pty".to_owned(),
        95.0,
        vec![25.0, 30.0, 28.0, 32.0, 29.0],
        Some(20_000),
        Some(8_000),
        150,
        50.0,
        15.0,
    );
    assert!(ok.passed, "{:?}", ok.failures);
    assert_eq!(ok.schema, BUDGETS_SCHEMA_V1);
    assert_eq!(ok.srxd_cold_init_ms, 95.0);
    assert_eq!(ok.srxd_startup_median_ms, 29.0);
    let json = format_budgets_json(&ok);
    assert!(parse_json(&json).is_ok(), "invalid budgets JSON: {json}");
    assert!(json.contains(BUDGETS_SCHEMA_V1), "{json}");
    assert!(json.contains("\"srxd_cold_init_ms\":95.000"), "{json}");

    let slow = evaluate_runtime_budgets(
        "srxd".to_owned(),
        "srx-pty".to_owned(),
        100.0,
        vec![140.0, 155.0, 160.0],
        Some(20_000),
        Some(8_000),
        150,
        50.0,
        15.0,
    );
    assert!(!slow.passed);
    assert!(
        slow.failures.iter().any(|f| f.contains("median startup")),
        "{:?}",
        slow.failures
    );

    let heavy = evaluate_runtime_budgets(
        "srxd".to_owned(),
        "srx-pty".to_owned(),
        80.0,
        vec![20.0],
        Some(50_000),
        Some(15_000),
        150,
        50.0,
        15.0,
    );
    assert!(!heavy.passed);
    assert!(heavy.failures.iter().any(|f| f.contains("srxd idle RSS")));
    assert!(
        heavy
            .failures
            .iter()
            .any(|f| f.contains("srx-pty idle RSS"))
    );

    let unsampled = evaluate_runtime_budgets(
        "srxd".to_owned(),
        "srx-pty".to_owned(),
        80.0,
        vec![20.0],
        None,
        Some(0),
        150,
        50.0,
        15.0,
    );
    assert!(!unsampled.passed);
    assert_eq!(unsampled.failures.len(), 2);
}

#[test]
fn budgets_receipt_writes_atomically_and_refuses_symlinks() {
    let base = std::env::temp_dir().join(format!(
        "srx-w73-budgets-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let out = base.join("report.json");
    let report = evaluate_runtime_budgets(
        "srxd".to_owned(),
        "srx-pty".to_owned(),
        80.0,
        vec![25.0],
        Some(10_000),
        Some(5_000),
        150,
        50.0,
        15.0,
    );
    write_budgets_receipt(&out, &report).unwrap_or_else(|e| panic!("write receipt: {e}"));
    let body = std::fs::read_to_string(&out).unwrap_or_else(|e| panic!("read receipt: {e}"));
    assert!(parse_json(body.trim()).is_ok());

    #[cfg(unix)]
    {
        let link = base.join("link.json");
        std::os::unix::fs::symlink(&out, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(write_budgets_receipt(&link, &report).is_err());
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn parses_confinement_args_defaults_overrides_and_rejections() {
    let defaults = parse_confinement_args(&[]).unwrap_or_else(|e| panic!("defaults: {e}"));
    assert!(!defaults.release);
    assert!(!defaults.skip_build);
    assert!(defaults.bin_dir.is_none());
    assert!(!defaults.skip_sandbox_tests);
    assert!(defaults.out_path.is_none());
    assert!(!defaults.as_json);

    let full = parse_confinement_args(&[
        "--release".to_owned(),
        "--skip-build".to_owned(),
        "--bin-dir".to_owned(),
        "target/release".to_owned(),
        "--skip-sandbox-tests".to_owned(),
        "--out=target/conf.json".to_owned(),
        "--json".to_owned(),
    ])
    .unwrap_or_else(|e| panic!("full args: {e}"));
    assert!(full.release);
    assert!(full.skip_build);
    assert_eq!(full.bin_dir.as_deref(), Some(Path::new("target/release")));
    assert!(full.skip_sandbox_tests);
    assert_eq!(
        full.out_path.as_deref(),
        Some(Path::new("target/conf.json"))
    );
    assert!(full.as_json);

    assert!(parse_confinement_args(&["--bin-dir".to_owned(), "target/debug".to_owned()]).is_err());
    assert!(parse_confinement_args(&["--unknown".to_owned()]).is_err());
    assert!(parse_confinement_args(&["--out".to_owned()]).is_err());
}

#[test]
fn parse_doctor_confinement_json_reads_top_level_and_fails_closed() {
    let sample = r#"{
        "best_effort_ack": { "os": "shadowed-os", "egress_enforcement": "None" },
        "os": "macos",
        "arch": "aarch64",
        "backend_id": "seatbelt",
        "egress_enforcement": "BestEffort",
        "cedar_schema_valid": true
    }"#;
    let probe = parse_doctor_confinement_json(sample).unwrap_or_else(|e| panic!("probe: {e}"));
    assert_eq!(probe.os, "macos");
    assert_eq!(probe.arch, "aarch64");
    assert_eq!(probe.backend_id, "seatbelt");
    assert_eq!(probe.egress_enforcement, "BestEffort");
    assert!(probe.cedar_schema_valid);

    let invalid_tier = r#"{
        "os": "linux",
        "arch": "x86_64",
        "backend_id": "landlock",
        "egress_enforcement": "Unknown",
        "cedar_schema_valid": true
    }"#;
    assert!(parse_doctor_confinement_json(invalid_tier).is_err());

    let missing_cedar = r#"{
        "os": "windows",
        "arch": "x86_64",
        "backend_id": "job-object",
        "egress_enforcement": "Strict"
    }"#;
    assert!(parse_doctor_confinement_json(missing_cedar).is_err());
}

#[test]
fn evaluate_confinement_report_validates_pass_and_failures() {
    let pass = evaluate_confinement_report(ConfinementEvalInput {
        os: "macos".to_owned(),
        arch: "aarch64".to_owned(),
        srx_bin: "target/debug/srx".to_owned(),
        srx_proxy_bin: "target/debug/srx-proxy".to_owned(),
        srx_jail_bin: "target/debug/srx-jail".to_owned(),
        backend_id: "seatbelt".to_owned(),
        egress_enforcement: "BestEffort".to_owned(),
        cedar_schema_valid: true,
        doctor_json_exit_ok: true,
        doctor_plain_exit_ok: true,
        sandbox_bins_ok: true,
        sandbox_tests_status: "passed".to_owned(),
        extra_failures: Vec::new(),
    });
    assert!(pass.passed);
    assert_eq!(pass.schema, CONFINEMENT_SCHEMA_V1);
    assert_eq!(
        pass.egress_enforcement_label,
        "EgressEnforcement=BestEffort"
    );
    assert!(pass.failures.is_empty());

    let fail = evaluate_confinement_report(ConfinementEvalInput {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        srx_bin: "target/debug/srx".to_owned(),
        srx_proxy_bin: "target/debug/srx-proxy".to_owned(),
        srx_jail_bin: "target/debug/srx-jail".to_owned(),
        backend_id: String::new(),
        egress_enforcement: "Bogus".to_owned(),
        cedar_schema_valid: false,
        doctor_json_exit_ok: false,
        doctor_plain_exit_ok: false,
        sandbox_bins_ok: false,
        sandbox_tests_status: "failed".to_owned(),
        extra_failures: vec!["parse failure".to_owned()],
    });
    assert!(!fail.passed);
    assert!(fail.failures.len() >= 7);
}

#[test]
fn confinement_receipt_writes_atomically_and_refuses_symlinks() {
    let base = std::env::temp_dir().join(format!(
        "srx-w74-confinement-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let out = base.join("confinement.json");
    let report = evaluate_confinement_report(ConfinementEvalInput {
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        srx_bin: "target/debug/srx".to_owned(),
        srx_proxy_bin: "target/debug/srx-proxy".to_owned(),
        srx_jail_bin: "target/debug/srx-jail".to_owned(),
        backend_id: "bwrap".to_owned(),
        egress_enforcement: "Strict".to_owned(),
        cedar_schema_valid: true,
        doctor_json_exit_ok: true,
        doctor_plain_exit_ok: true,
        sandbox_bins_ok: true,
        sandbox_tests_status: "skipped".to_owned(),
        extra_failures: Vec::new(),
    });
    write_confinement_receipt(&out, &report).unwrap_or_else(|e| panic!("write receipt: {e}"));
    let body = std::fs::read_to_string(&out).unwrap_or_else(|e| panic!("read receipt: {e}"));
    assert!(body.contains(CONFINEMENT_SCHEMA_V1));
    assert!(body.contains("EgressEnforcement=Strict"));
    assert_eq!(format_confinement_json(&report).trim(), body.trim());
    assert!(parse_json(body.trim()).is_ok());

    #[cfg(unix)]
    {
        let link = base.join("link.json");
        std::os::unix::fs::symlink(&out, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(write_confinement_receipt(&link, &report).is_err());
    }
    let _ = std::fs::remove_dir_all(&base);
}
