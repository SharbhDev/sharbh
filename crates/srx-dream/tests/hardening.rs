#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Hardening integration tests for `srx-dream` redaction, serde, budget, ledger, worker, and CLI.

use srx_dream::{
    CandidateProposal, CandidateProposer, DeterministicVerifier, DreamBudget, DreamBudgetTracker,
    DreamError, DreamJournalRecord, DreamLedger, DreamRunConfig, DreamWorker, MAX_SCORE_MILLI,
    RoundContext, StopReason, compute_prompt_digest, sanitize_proposal_for_admission,
};
use srx_oracle::{AuditorView, AuthorView, EvalUtc, OracleBarrier, OracleError, OracleReceipt};
use srx_proto::{Disposition, Sha256Digest, Sha384Digest, TrustRank};
use srx_verify::VerifyReport;
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn clean_proposal() -> CandidateProposal {
    CandidateProposal {
        candidate_id: "cand-1".to_owned(),
        round: 1,
        tree_sha384: Sha384Digest([0x11; 48]),
        diff_summary: "clean patch".to_owned(),
        prompt_sha256: compute_prompt_digest("private prompt"),
        tokens_consumed: 100,
        wall_ms: 10,
        score_milli: 500,
        metadata: BTreeMap::new(),
    }
}

#[test]
fn redact_blocks_separator_evasion_zero_digests_and_unknown_serde_fields() {
    for evasive_key in ["api.key", "raw.prompt", "system/prompt", "auth:header"] {
        let mut p = clean_proposal();
        p.metadata.insert(evasive_key.to_owned(), "val".to_owned());
        assert!(
            matches!(
                sanitize_proposal_for_admission(&p),
                Err(DreamError::PromptOrSecretLeakDetected(_))
            ),
            "expected rejection for metadata key '{evasive_key}'"
        );
    }

    let mut zero_tree = clean_proposal();
    zero_tree.tree_sha384 = Sha384Digest([0u8; 48]);
    assert!(matches!(
        sanitize_proposal_for_admission(&zero_tree),
        Err(DreamError::PromptOrSecretLeakDetected(_))
    ));

    let mut zero_prompt = clean_proposal();
    zero_prompt.prompt_sha256 = Sha256Digest([0u8; 32]);
    assert!(matches!(
        sanitize_proposal_for_admission(&zero_prompt),
        Err(DreamError::PromptOrSecretLeakDetected(_))
    ));

    let bad_budget = r#"{"max_rounds":1,"max_stall_rounds":1,"max_total_tokens":100,"max_wall_ms":100,"max_oracle_probes":1,"egress_tier":"AirgapLocal","extra":true}"#;
    assert!(serde_json::from_str::<DreamBudget>(bad_budget).is_err());

    let mut prop_val =
        serde_json::to_value(clean_proposal()).unwrap_or_else(|e| panic!("ser: {e}"));
    if let Some(obj) = prop_val.as_object_mut() {
        obj.insert("extra".to_owned(), serde_json::json!(true));
    }
    assert!(serde_json::from_value::<CandidateProposal>(prop_val).is_err());

    let rec = DreamJournalRecord {
        round: 1,
        candidate_id: "c1".to_owned(),
        tree_sha384: Sha384Digest([1u8; 48]),
        prompt_sha256: compute_prompt_digest("p"),
        disposition: Disposition::Hold,
        oracle_receipt_id: None,
        oracle_verdict: None,
        stop_reason: None,
        eval_utc: "2026-12-21T12:00:00Z".to_owned(),
        source_trust_rank: TrustRank::UntrustedExternal,
    };
    let mut rec_val = serde_json::to_value(rec).unwrap_or_else(|e| panic!("ser rec: {e}"));
    if let Some(obj) = rec_val.as_object_mut() {
        obj.insert("extra".to_owned(), serde_json::json!(true));
    }
    assert!(serde_json::from_value::<DreamJournalRecord>(rec_val).is_err());
}

#[test]
fn budget_tracker_and_ledger_enforce_round_cap_score_clamp_and_field_hygiene() {
    let budget = DreamBudget {
        max_rounds: 1,
        ..DreamBudget::default()
    };
    let mut tracker = DreamBudgetTracker::new(budget).unwrap_or_else(|e| panic!("tracker: {e}"));
    assert_eq!(tracker.charge_proposal(10, 5), None);
    assert_eq!(
        tracker.charge_proposal(10, 5),
        Some(StopReason::MaxRoundsExhausted)
    );
    let _ = tracker.record_score(u32::MAX);
    assert_eq!(tracker.best_score_milli, Some(MAX_SCORE_MILLI));

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-dream-hard-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let ledger =
        DreamLedger::open(dir.join("ledger.jsonl")).unwrap_or_else(|e| panic!("open: {e}"));

    let bad_cand = DreamJournalRecord {
        round: 1,
        candidate_id: "bad\x07id".to_owned(),
        tree_sha384: Sha384Digest([1u8; 48]),
        prompt_sha256: compute_prompt_digest("p"),
        disposition: Disposition::Hold,
        oracle_receipt_id: None,
        oracle_verdict: None,
        stop_reason: None,
        eval_utc: "2026-12-21T12:00:00Z".to_owned(),
        source_trust_rank: TrustRank::UntrustedExternal,
    };
    assert!(matches!(
        ledger.append(&bad_cand),
        Err(DreamError::Ledger(_))
    ));

    let bad_utc = DreamJournalRecord {
        candidate_id: "ok-id".to_owned(),
        eval_utc: "2026-12-21\n12:00:00Z".to_owned(),
        ..bad_cand
    };
    assert!(matches!(
        ledger.append(&bad_utc),
        Err(DreamError::Ledger(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

struct EmptyProposer;
impl CandidateProposer for EmptyProposer {
    fn propose(&mut self, _ctx: &RoundContext) -> Result<Option<CandidateProposal>, DreamError> {
        Ok(None)
    }
}

struct EmptyVerifier;
impl DeterministicVerifier for EmptyVerifier {
    fn verify(&mut self, _proposal: &CandidateProposal) -> Result<Vec<VerifyReport>, DreamError> {
        Ok(Vec::new())
    }
}

struct StubOracle;
impl OracleBarrier for StubOracle {
    fn evaluate(&self, _view: AuthorView) -> Result<AuditorView, OracleError> {
        Err(OracleError::IsolationCheckFailed {
            reason: "should not be called".to_owned(),
        })
    }

    fn pending_receipts(&self, _limit: usize) -> Result<Vec<OracleReceipt>, OracleError> {
        Ok(Vec::new())
    }

    fn ack_receipts(&self, _receipt_ids: &[[u8; 16]]) -> Result<(), OracleError> {
        Ok(())
    }
}

#[test]
fn worker_and_cli_reject_zero_run_id_bad_rfc3339_and_trailing_args() {
    let mut worker = DreamWorker::new(EmptyProposer, EmptyVerifier, StubOracle, None);
    let zero_run_cfg = DreamRunConfig {
        run_id: [0u8; 16],
        task_id: "t".to_owned(),
        suite_id: "s".to_owned(),
        eval_utc: EvalUtc("2026-12-21T12:00:00Z".to_owned()),
        budget: DreamBudget::default(),
    };
    assert!(matches!(
        worker.run(&zero_run_cfg),
        Err(DreamError::InvalidBudget(_))
    ));

    for bad_utc in [
        "not-a-date",
        "2026-02-30T12:00:00Z",
        "2026-12-21T12:00:00+05:30",
    ] {
        let cfg = DreamRunConfig {
            run_id: [1u8; 16],
            eval_utc: EvalUtc(bad_utc.to_owned()),
            ..zero_run_cfg.clone()
        };
        assert!(
            matches!(worker.run(&cfg), Err(DreamError::InvalidBudget(_))),
            "expected InvalidBudget for eval_utc '{bad_utc}'"
        );
    }

    let out = Command::new(env!("CARGO_BIN_EXE_srx-dream"))
        .args(["--self-test", "--unexpected"])
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-dream: {e}"));
    assert!(!out.status.success());
}

#[test]
fn deep_dream_invisible_bidi_secrets_and_expanded_keys_blocked() {
    for banned_key in [
        "passphrase",
        "client_secret",
        "signing_key",
        "webhook_secret",
        "session_token",
        "auth_token",
        "refresh_token",
        "access_token",
        "tls.pem",
    ] {
        let mut p = clean_proposal();
        p.metadata
            .insert(banned_key.to_owned(), "placeholder".to_owned());
        assert!(
            matches!(
                sanitize_proposal_for_admission(&p),
                Err(DreamError::PromptOrSecretLeakDetected(_))
            ),
            "expected rejection for forbidden key '{banned_key}'"
        );
    }

    // Zero-width space inside a secret token must not bypass secret scanning.
    let mut zwsp_prop = clean_proposal();
    zwsp_prop.diff_summary = "ghp_\u{200B}1234567890abcdefghijklmnopqrstuvwxyz".to_owned();
    assert!(matches!(
        sanitize_proposal_for_admission(&zwsp_prop),
        Err(DreamError::PromptOrSecretLeakDetected(_))
    ));

    // BiDi override inside candidate_id rejected.
    let mut bidi_prop = clean_proposal();
    bidi_prop.candidate_id = "cand\u{202E}1".to_owned();
    assert!(matches!(
        sanitize_proposal_for_admission(&bidi_prop),
        Err(DreamError::PromptOrSecretLeakDetected(_))
    ));

    // DreamLedger rejects BiDi path and invisible-char-split secrets, and still repairs truncated tails.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-dream-deep-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let bidi_path = dir.join("led\u{202E}ger.jsonl");
    assert!(matches!(
        DreamLedger::open(&bidi_path),
        Err(DreamError::Ledger(_))
    ));

    let ledger_path = dir.join("clean.jsonl");
    let ledger = DreamLedger::open(&ledger_path).unwrap_or_else(|e| panic!("open: {e}"));
    let zwsp_rec = DreamJournalRecord {
        round: 1,
        candidate_id: "ghp_\u{200B}1234567890abcdefghijklmnopqrstuvwxyz".to_owned(),
        tree_sha384: Sha384Digest([2u8; 48]),
        prompt_sha256: compute_prompt_digest("p"),
        disposition: Disposition::Hold,
        oracle_receipt_id: None,
        oracle_verdict: None,
        stop_reason: None,
        eval_utc: "2026-12-21T12:00:00Z".to_owned(),
        source_trust_rank: TrustRank::UntrustedExternal,
    };
    assert!(matches!(
        ledger.append(&zwsp_rec),
        Err(DreamError::Ledger(_))
    ));

    // Write a truncated trailing line and ensure append repairs it cleanly.
    fs::write(&ledger_path, b"{\"round\":1,\"trunc").unwrap_or_else(|e| panic!("seed: {e}"));
    let clean_rec = DreamJournalRecord {
        candidate_id: "cand-repaired".to_owned(),
        ..zwsp_rec
    };
    ledger
        .append(&clean_rec)
        .unwrap_or_else(|e| panic!("append after repair: {e}"));
    let recovered = ledger.recover().unwrap_or_else(|e| panic!("recover: {e}"));
    assert_eq!(recovered.records.len(), 1);
    assert_eq!(recovered.records[0].candidate_id, "cand-repaired");

    // DreamWorker rejects BiDi and secret-bearing task_id / suite_id.
    let mut worker = DreamWorker::new(EmptyProposer, EmptyVerifier, StubOracle, None);
    let base_cfg = DreamRunConfig {
        run_id: [7u8; 16],
        task_id: "task-ok".to_owned(),
        suite_id: "suite-ok".to_owned(),
        eval_utc: EvalUtc("2026-12-21T12:00:00Z".to_owned()),
        budget: DreamBudget::default(),
    };
    assert!(matches!(
        worker.run(&DreamRunConfig {
            task_id: "task\u{202E}bidi".to_owned(),
            ..base_cfg.clone()
        }),
        Err(DreamError::InvalidBudget(_))
    ));
    assert!(matches!(
        worker.run(&DreamRunConfig {
            suite_id: "ghp_1234567890abcdefghijklmnopqrstuvwxyz".to_owned(),
            ..base_cfg
        }),
        Err(DreamError::PromptOrSecretLeakDetected(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ledger_recover_discards_torn_multibyte_utf8_tail() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-dream-utf8-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let ledger_path = dir.join("dream.jsonl");
    let ledger = DreamLedger::open(&ledger_path).unwrap_or_else(|e| panic!("open: {e}"));
    let rec = DreamJournalRecord {
        round: 1,
        candidate_id: "caf\u{e9}-1".to_owned(),
        tree_sha384: Sha384Digest([3u8; 48]),
        prompt_sha256: compute_prompt_digest("p"),
        disposition: Disposition::Hold,
        oracle_receipt_id: None,
        oracle_verdict: None,
        stop_reason: None,
        eval_utc: "2026-12-21T12:00:00Z".to_owned(),
        source_trust_rank: TrustRank::UntrustedExternal,
    };
    ledger
        .append(&rec)
        .unwrap_or_else(|e| panic!("append non-ASCII record: {e}"));

    // A crash inside `write_all` cuts the next record inside the two-byte `é` sequence.
    let mut torn = fs::read(&ledger_path).unwrap_or_else(|e| panic!("read: {e}"));
    torn.extend_from_slice(b"{\"round\":2,\"candidate_id\":\"caf\xC3");
    fs::write(&ledger_path, &torn).unwrap_or_else(|e| panic!("seed torn tail: {e}"));
    let recovered = ledger
        .recover()
        .unwrap_or_else(|e| panic!("recover must discard a torn UTF-8 tail: {e}"));
    assert_eq!(recovered.records.len(), 1);
    assert_eq!(recovered.records[0].candidate_id, "caf\u{e9}-1");
    assert!(recovered.truncated_tail_discarded);

    // The next append repairs the torn tail and recovery sees a clean ledger.
    let rec2 = DreamJournalRecord {
        round: 2,
        candidate_id: "caf\u{e9}-2".to_owned(),
        ..rec.clone()
    };
    ledger
        .append(&rec2)
        .unwrap_or_else(|e| panic!("append after torn tail: {e}"));
    let recovered = ledger.recover().unwrap_or_else(|e| panic!("recover: {e}"));
    assert_eq!(recovered.records.len(), 2);
    assert_eq!(recovered.completed_rounds, 2);
    assert!(!recovered.truncated_tail_discarded);

    // Invalid UTF-8 in a non-trailing line stays a hard error.
    let mut corrupt = serde_json::to_vec(&rec).unwrap_or_else(|e| panic!("serialize: {e}"));
    let e_acute = corrupt
        .windows(2)
        .position(|w| w == [0xC3, 0xA9])
        .unwrap_or_else(|| panic!("serialized record must hold the UTF-8 bytes of `é`"));
    // Keep the lone lead byte `0xC3` and drop its continuation byte `0xA9`.
    corrupt.remove(e_acute + 1);
    corrupt.push(b'\n');
    corrupt.extend_from_slice(&fs::read(&ledger_path).unwrap_or_else(|e| panic!("read: {e}")));
    fs::write(&ledger_path, &corrupt).unwrap_or_else(|e| panic!("seed corrupt line: {e}"));
    match ledger.recover() {
        Err(DreamError::Ledger(msg)) => assert!(
            msg.contains("corrupt non-trailing ledger line 1:"),
            "unexpected ledger error: {msg}"
        ),
        other => panic!("expected a corrupt line 1 error, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
}
