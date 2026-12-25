//! Deterministic `Bucket D` evaluators for external benchmarks (`V-TEST-26`)
//! and `Miri` unsafe-leaf boundary reports (`V-TEST-10`).

use crate::engine::is_valid_rfc3339_utc;
use crate::{CacheKey, FailureAttribution, VerificationFinding, VerifyError, VerifyReport};
use serde::{Deserialize, Serialize};
use srx_proto::{
    AssuranceRank, Bucket, BufferRev, ByteOffset, ByteSpan, ChangeId, ContentDigest, Disposition,
    EvidenceTier, Oid, ProtoVersion, Sha384Digest, Verdict, VerificationEnvelope,
    VerificationStatus, VerifyLane,
};
use std::collections::BTreeMap;

/// Maximum cold minimal hello-tax tokens (`specs/agent.md` `V-AGT-01`).
pub const ADEMARK_MAX_HELLO_TAX_TOKENS: u32 = 1_000;
/// Maximum startup `SKILL.md` stub size in tokens (`specs/agent.md` `V-AGT-01`).
pub const ADEMARK_MAX_STUB_TOKENS: u32 = 100;
/// Maximum `srxd` cold-start time in milliseconds (`specs/kernel.md`).
pub const ADEMARK_MAX_COLD_START_MS: u64 = 150;
/// Maximum `srxd` idle RSS in MiB (`specs/kernel.md`).
pub const ADEMARK_MAX_SRXD_IDLE_RSS_MIB: u64 = 50;
/// Maximum `srx-tui` idle RSS in MiB (`specs/surfaces.md` `INV-SURF-14`).
pub const ADEMARK_MAX_TUI_IDLE_RSS_MIB: u64 = 30;
/// Maximum `srx-ui` idle RSS in MiB (`specs/surfaces.md` `INV-SURF-14`).
pub const ADEMARK_MAX_UI_IDLE_RSS_MIB: u64 = 250;
/// Maximum p95 typing lag in milliseconds.
pub const ADEMARK_MAX_TYPING_LAG_P95_MS: u64 = 16;

/// Maximum `adebench` Door category score (`specs/verify.md` §3.5).
pub const ADEBENCH_MAX_DOOR_PTS: u16 = 25;
/// Maximum `adebench` Updates category score (`specs/verify.md` §3.5).
pub const ADEBENCH_MAX_UPDATES_PTS: u16 = 10;
/// Maximum `adebench` Time category score (`specs/verify.md` §3.5).
pub const ADEBENCH_MAX_TIME_PTS: u16 = 10;
/// Maximum `adebench` Abstention category score (`specs/verify.md` §3.5).
pub const ADEBENCH_MAX_ABSTENTION_PTS: u16 = 10;
/// Maximum `adebench` combined score (`specs/verify.md` §3.5).
pub const ADEBENCH_MAX_TOTAL_PTS: u16 = 55;

/// Audited FFI and OS leaf crates allowed to contain `#![deny(unsafe_code)]` (`validate.rs`).
pub const ALLOWED_UNSAFE_LEAF_CRATES: &[&str] = &[
    "srx-proto-sys",
    "srx-pty-sys",
    "srx-sandbox-sys",
    "srx-pqc-sys",
    "srx-arcade-sys",
    "srx-mobile",
];

const MAX_ADVISORY_JOINED_BYTES: usize = 2_048;

/// External benchmark or sanitizer suite covered by deterministic evaluators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BenchSuite {
    Ademark,
    AdeBench,
    AdebenchMemory,
    MiriBoundary,
}

/// Regression ceilings evaluated against an [`AdemarkSample`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdemarkBudget {
    pub max_hello_tax_tokens: u32,
    pub max_stub_tokens: u32,
    pub max_cold_start_ms: u64,
    pub max_srxd_idle_rss_mib: u64,
    pub max_tui_idle_rss_mib: u64,
    pub max_ui_idle_rss_mib: u64,
    pub max_typing_lag_p95_ms: u64,
    pub max_net_tokens_per_task: Option<u64>,
}

/// Computes the display-relative smoothness-floor frame budget in milliseconds.
pub fn display_target_budget_ms(refresh_mhz: u32) -> u64 {
    let eff = if refresh_mhz == 0 {
        60_000
    } else {
        refresh_mhz
    };
    (1_000_000_000u64 / u64::from(eff))
        .clamp(4_170, 16_670)
        .div_ceil(1_000)
}

impl AdemarkBudget {
    /// Returns a budget with `max_typing_lag_p95_ms` tightened to `refresh_mhz`.
    pub fn for_display_refresh(refresh_mhz: u32) -> Self {
        Self {
            max_typing_lag_p95_ms: display_target_budget_ms(refresh_mhz)
                .min(ADEMARK_MAX_TYPING_LAG_P95_MS),
            ..Self::default()
        }
    }
}

impl Default for AdemarkBudget {
    fn default() -> Self {
        Self {
            max_hello_tax_tokens: ADEMARK_MAX_HELLO_TAX_TOKENS,
            max_stub_tokens: ADEMARK_MAX_STUB_TOKENS,
            max_cold_start_ms: ADEMARK_MAX_COLD_START_MS,
            max_srxd_idle_rss_mib: ADEMARK_MAX_SRXD_IDLE_RSS_MIB,
            max_tui_idle_rss_mib: ADEMARK_MAX_TUI_IDLE_RSS_MIB,
            max_ui_idle_rss_mib: ADEMARK_MAX_UI_IDLE_RSS_MIB,
            max_typing_lag_p95_ms: ADEMARK_MAX_TYPING_LAG_P95_MS,
            max_net_tokens_per_task: None,
        }
    }
}

/// Sample emitted by an out-of-process `ADEMark` run (`specs/verify.md` §3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdemarkSample {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub tree_sha384: Sha384Digest,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub cold_start_ms: u64,
    pub srxd_idle_rss_mib: u64,
    pub tui_idle_rss_mib: Option<u64>,
    pub ui_idle_rss_mib: Option<u64>,
    pub hello_tax_tokens: u32,
    pub max_stub_tokens: u32,
    pub net_tokens_per_task: u64,
    pub typing_lag_p95_ms: u64,
    pub network_cut_30s_recovered: bool,
    pub bare_cli_baseline_ok: bool,
    pub branding_uses_ademark: bool,
    pub recorded_ns: i64,
}

/// Sample emitted by an out-of-process `ADE-bench` `dbt` run (`specs/verify.md` §3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdeBenchSample {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub tree_sha384: Sha384Digest,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub total_tickets: u32,
    pub passed_tickets: u32,
    pub failed_dbt_tests: u32,
    pub min_pass_rate_bps: u16,
    pub short_lived_proxy_creds_only: bool,
    pub dbt_manifest_sha256: [u8; 32],
    pub recorded_ns: i64,
}

/// Sample emitted by an out-of-process `adebench` memory-recall run (`specs/verify.md` §3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdebenchMemorySample {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub tree_sha384: Sha384Digest,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub lane: VerifyLane,
    pub door_pts: u16,
    pub updates_pts: u16,
    pub time_pts: u16,
    pub abstention_pts: u16,
    pub min_total_pts: u16,
    pub used_llm_judge: bool,
    pub recorded_ns: i64,
}

/// Sample emitted by an out-of-process `cargo +nightly miri` run (`V-TEST-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiriBoundarySample {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub tree_sha384: Sha384Digest,
    pub eval_utc: String,
    pub duration_ms: u64,
    pub crate_name: String,
    pub stacked_borrows_exit_code: i32,
    pub stacked_borrows_stderr: String,
    pub tree_borrows_advisory_warnings: Vec<String>,
    pub recorded_ns: i64,
}

fn zero_span() -> ByteSpan {
    ByteSpan {
        start: ByteOffset(0),
        end: ByteOffset(0),
        rev: BufferRev(0),
    }
}

fn make_finding(
    rule_id: &str,
    evidence_tier: EvidenceTier,
    assurance_rank: AssuranceRank,
    attribution: FailureAttribution,
    path: &str,
    message: String,
) -> VerificationFinding {
    VerificationFinding {
        rule_id: rule_id.to_owned(),
        bucket: Bucket::Deterministic,
        evidence_tier,
        assurance_rank,
        attribution,
        path: path.to_owned(),
        span: zero_span(),
        message,
        replay_token: None,
    }
}

fn validate_eval_utc(eval_utc: &str) -> Result<(), VerifyError> {
    if !is_valid_rfc3339_utc(eval_utc) {
        return Err(VerifyError::InvalidInput(format!(
            "invalid RFC 3339 UTC timestamp: {eval_utc}"
        )));
    }
    Ok(())
}

fn deterministic_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(b"\0");
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn deterministic_envelope_id(verifier_id: &str, evidence_digest: [u8; 32]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"srx.verify.envelope-id/v1\0");
    hasher.update(verifier_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(&evidence_digest);
    let full = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full.as_bytes()[..16]);
    out
}

struct ReportParams {
    verifier_id: &'static str,
    lane: VerifyLane,
    tier: EvidenceTier,
    change_id: ChangeId,
    tree_oid: Oid,
    tree_sha384: Sha384Digest,
    eval_utc: String,
    duration_ms: u64,
    recorded_ns: i64,
    rule_pack_sha256: [u8; 32],
    lane_config_sha256: [u8; 32],
    evidence_digest: [u8; 32],
    assurance_rank: AssuranceRank,
    findings: Vec<VerificationFinding>,
    attribution_on_fail: FailureAttribution,
    summary: String,
    metadata: BTreeMap<String, String>,
}

fn build_report(params: ReportParams) -> VerifyReport {
    let failed = !params.findings.is_empty();
    let status = if failed {
        VerificationStatus::Violated
    } else {
        VerificationStatus::Verified
    };
    let verdict = if failed { Verdict::Fail } else { Verdict::Pass };
    let disposition = if failed {
        Disposition::Block
    } else {
        Disposition::ShipEligible
    };
    let attribution = if failed {
        params.attribution_on_fail
    } else {
        FailureAttribution::NotApplicable
    };
    let tool_version = env!("CARGO_PKG_VERSION").to_owned();
    let envelope_id = deterministic_envelope_id(params.verifier_id, params.evidence_digest);

    VerifyReport {
        envelope: VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id,
            change_id: params.change_id,
            tree_oid: params.tree_oid,
            pre_tree_sha384: params.tree_sha384,
            post_tree_sha384: params.tree_sha384,
            bucket: Bucket::Deterministic,
            tier: params.tier,
            status,
            verdict,
            verifier_id: params.verifier_id.to_owned(),
            tool_version: tool_version.clone(),
            eval_utc: params.eval_utc,
            duration_ms: params.duration_ms,
            evidence_digest: ContentDigest(params.evidence_digest),
            read_only_verified: true,
            summary: params.summary,
        },
        lane: params.lane,
        assurance_rank: params.assurance_rank,
        disposition,
        attribution,
        cache_key: CacheKey {
            tree_sha384: params.tree_sha384,
            tool_id: params.verifier_id.to_owned(),
            tool_version,
            rule_pack_sha256: params.rule_pack_sha256,
            lane_config_sha256: params.lane_config_sha256,
        },
        recorded_ns: params.recorded_ns,
        replay_tokens: Vec::new(),
        findings: params.findings,
        metadata: params.metadata,
    }
}

/// Evaluates an `ADEMark` benchmark sample into a deterministic `Bucket D` [`VerifyReport`].
pub fn evaluate_ademark(
    sample: &AdemarkSample,
    budget: &AdemarkBudget,
) -> Result<VerifyReport, VerifyError> {
    validate_eval_utc(&sample.eval_utc)?;
    let mut findings = Vec::new();
    let rank = AssuranceRank::ScopedExecutedClean;

    if sample.branding_uses_ademark {
        findings.push(make_finding(
            "ADEMARK-BRANDING-PROHIBITED",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::PolicyDenied,
            "ademark",
            "ADEMark name cannot be used as Sharbh branding".to_owned(),
        ));
    }
    if sample.hello_tax_tokens >= budget.max_hello_tax_tokens {
        findings.push(make_finding(
            "ADEMARK-HELLO-TAX",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            format!(
                "hello-tax tokens {} reached ceiling {}",
                sample.hello_tax_tokens, budget.max_hello_tax_tokens
            ),
        ));
    }
    if sample.max_stub_tokens > budget.max_stub_tokens {
        findings.push(make_finding(
            "ADEMARK-STUB-BUDGET",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            format!(
                "max skill stub tokens {} exceeded ceiling {}",
                sample.max_stub_tokens, budget.max_stub_tokens
            ),
        ));
    }
    if sample.cold_start_ms >= budget.max_cold_start_ms {
        findings.push(make_finding(
            "ADEMARK-COLD-START",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            format!(
                "cold start {} ms reached ceiling {} ms",
                sample.cold_start_ms, budget.max_cold_start_ms
            ),
        ));
    }
    if sample.srxd_idle_rss_mib >= budget.max_srxd_idle_rss_mib {
        findings.push(make_finding(
            "ADEMARK-RSS-SRXD",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            format!(
                "srxd idle RSS {} MiB reached ceiling {} MiB",
                sample.srxd_idle_rss_mib, budget.max_srxd_idle_rss_mib
            ),
        ));
    }
    if let Some(tui_rss) = sample.tui_idle_rss_mib
        && tui_rss >= budget.max_tui_idle_rss_mib
    {
        findings.push(make_finding(
            "ADEMARK-RSS-TUI",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            format!(
                "srx-tui idle RSS {tui_rss} MiB reached ceiling {} MiB",
                budget.max_tui_idle_rss_mib
            ),
        ));
    }
    if let Some(ui_rss) = sample.ui_idle_rss_mib
        && ui_rss > budget.max_ui_idle_rss_mib
    {
        findings.push(make_finding(
            "ADEMARK-RSS-UI",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            format!(
                "srx-ui idle RSS {ui_rss} MiB exceeded ceiling {} MiB",
                budget.max_ui_idle_rss_mib
            ),
        ));
    }
    if sample.typing_lag_p95_ms > budget.max_typing_lag_p95_ms {
        findings.push(make_finding(
            "ADEMARK-TYPING-LAG",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            format!(
                "typing lag p95 {} ms exceeded ceiling {} ms",
                sample.typing_lag_p95_ms, budget.max_typing_lag_p95_ms
            ),
        ));
    }
    if !sample.network_cut_30s_recovered {
        findings.push(make_finding(
            "ADEMARK-NET-CUT",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            "30 s network-cut recovery check failed".to_owned(),
        ));
    }
    if !sample.bare_cli_baseline_ok {
        findings.push(make_finding(
            "ADEMARK-BASELINE",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            "Bare CLI baseline comparison failed".to_owned(),
        ));
    }
    if let Some(max_net) = budget.max_net_tokens_per_task
        && sample.net_tokens_per_task > max_net
    {
        findings.push(make_finding(
            "ADEMARK-NET-TOKENS",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ademark",
            format!(
                "net tokens per task {} exceeded ceiling {max_net}",
                sample.net_tokens_per_task
            ),
        ));
    }

    let sample_bytes = serde_json::to_vec(sample)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize ademark sample: {e}")))?;
    let budget_bytes = serde_json::to_vec(budget)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize ademark budget: {e}")))?;
    let evidence_digest = deterministic_digest(b"srx.verify.bench.ademark/v1", &sample_bytes);
    let lane_config_sha256 =
        deterministic_digest(b"srx.verify.bench.ademark.cfg/v1", &budget_bytes);

    let attribution_on_fail = findings
        .first()
        .map_or(FailureAttribution::CodeDefect, |f| f.attribution);
    let summary = if findings.is_empty() {
        format!(
            "ADEMark passed: hello_tax={} cold_start_ms={} srxd_rss_mib={}",
            sample.hello_tax_tokens, sample.cold_start_ms, sample.srxd_idle_rss_mib
        )
    } else {
        format!("ADEMark failed with {} violation(s)", findings.len())
    };
    let mut metadata = BTreeMap::new();
    metadata.insert("suite".to_owned(), "ADEMark".to_owned());
    metadata.insert(
        "hello_tax_tokens".to_owned(),
        sample.hello_tax_tokens.to_string(),
    );
    metadata.insert("cold_start_ms".to_owned(), sample.cold_start_ms.to_string());
    metadata.insert(
        "srxd_idle_rss_mib".to_owned(),
        sample.srxd_idle_rss_mib.to_string(),
    );
    metadata.insert(
        "net_tokens_per_task".to_owned(),
        sample.net_tokens_per_task.to_string(),
    );

    Ok(build_report(ReportParams {
        verifier_id: "srx-verify-bench-ademark",
        lane: VerifyLane::Lane2,
        tier: EvidenceTier::DynamicTest,
        change_id: sample.change_id,
        tree_oid: sample.tree_oid,
        tree_sha384: sample.tree_sha384,
        eval_utc: sample.eval_utc.clone(),
        duration_ms: sample.duration_ms,
        recorded_ns: sample.recorded_ns,
        rule_pack_sha256: deterministic_digest(b"srx.verify.rule.ademark/v1", b"v1"),
        lane_config_sha256,
        evidence_digest,
        assurance_rank: rank,
        findings,
        attribution_on_fail,
        summary,
        metadata,
    }))
}

/// Evaluates an `ADE-bench` `dbt` sample into a deterministic `Bucket D` [`VerifyReport`].
pub fn evaluate_ade_bench(sample: &AdeBenchSample) -> Result<VerifyReport, VerifyError> {
    validate_eval_utc(&sample.eval_utc)?;
    if sample.total_tickets == 0 {
        return Err(VerifyError::InvalidInput(
            "ADE-bench total_tickets must be greater than zero".to_owned(),
        ));
    }
    if sample.passed_tickets > sample.total_tickets {
        return Err(VerifyError::InvalidInput(
            "ADE-bench passed_tickets cannot exceed total_tickets".to_owned(),
        ));
    }
    if sample.min_pass_rate_bps > 10_000 {
        return Err(VerifyError::InvalidInput(
            "ADE-bench min_pass_rate_bps cannot exceed 10000".to_owned(),
        ));
    }

    let mut findings = Vec::new();
    let rank = AssuranceRank::ScopedExecutedClean;
    let pass_rate_bps =
        (u64::from(sample.passed_tickets) * 10_000) / u64::from(sample.total_tickets);

    if !sample.short_lived_proxy_creds_only {
        findings.push(make_finding(
            "ADE-BENCH-STATIC-CREDS",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::PolicyDenied,
            "ade-bench",
            "ADE-bench requires short-lived proxy credentials only".to_owned(),
        ));
    }
    if sample.failed_dbt_tests > 0 {
        findings.push(make_finding(
            "ADE-BENCH-DBT-FAIL",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ade-bench",
            format!("{} dbt test(s) failed", sample.failed_dbt_tests),
        ));
    }
    if pass_rate_bps < u64::from(sample.min_pass_rate_bps) {
        findings.push(make_finding(
            "ADE-BENCH-PASS-RATE",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "ade-bench",
            format!(
                "pass rate {pass_rate_bps} bps below required {} bps",
                sample.min_pass_rate_bps
            ),
        ));
    }

    let sample_bytes = serde_json::to_vec(sample)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize ade-bench sample: {e}")))?;
    let evidence_digest = deterministic_digest(b"srx.verify.bench.ade-bench/v1", &sample_bytes);
    let attribution_on_fail = findings
        .first()
        .map_or(FailureAttribution::CodeDefect, |f| f.attribution);
    let summary = if findings.is_empty() {
        format!(
            "ADE-bench passed: {}/{} tickets ({pass_rate_bps} bps)",
            sample.passed_tickets, sample.total_tickets
        )
    } else {
        format!("ADE-bench failed with {} violation(s)", findings.len())
    };
    let mut metadata = BTreeMap::new();
    metadata.insert("suite".to_owned(), "ADE-bench".to_owned());
    metadata.insert(
        "passed_tickets".to_owned(),
        sample.passed_tickets.to_string(),
    );
    metadata.insert("total_tickets".to_owned(), sample.total_tickets.to_string());
    metadata.insert("pass_rate_bps".to_owned(), pass_rate_bps.to_string());

    Ok(build_report(ReportParams {
        verifier_id: "srx-verify-bench-ade-bench",
        lane: VerifyLane::Lane2,
        tier: EvidenceTier::DynamicTest,
        change_id: sample.change_id,
        tree_oid: sample.tree_oid,
        tree_sha384: sample.tree_sha384,
        eval_utc: sample.eval_utc.clone(),
        duration_ms: sample.duration_ms,
        recorded_ns: sample.recorded_ns,
        rule_pack_sha256: sample.dbt_manifest_sha256,
        lane_config_sha256: deterministic_digest(
            b"srx.verify.bench.ade-bench.cfg/v1",
            &sample.min_pass_rate_bps.to_be_bytes(),
        ),
        evidence_digest,
        assurance_rank: rank,
        findings,
        attribution_on_fail,
        summary,
        metadata,
    }))
}

/// Evaluates an `adebench` memory-recall sample into a deterministic `Bucket D` [`VerifyReport`].
pub fn evaluate_adebench_memory(
    sample: &AdebenchMemorySample,
) -> Result<VerifyReport, VerifyError> {
    validate_eval_utc(&sample.eval_utc)?;
    if sample.lane == VerifyLane::Lane0 {
        return Err(VerifyError::InvalidInput(
            "adebench memory evaluation requires Lane1 or Lane2".to_owned(),
        ));
    }
    if sample.door_pts > ADEBENCH_MAX_DOOR_PTS
        || sample.updates_pts > ADEBENCH_MAX_UPDATES_PTS
        || sample.time_pts > ADEBENCH_MAX_TIME_PTS
        || sample.abstention_pts > ADEBENCH_MAX_ABSTENTION_PTS
        || sample.min_total_pts > ADEBENCH_MAX_TOTAL_PTS
    {
        return Err(VerifyError::InvalidInput(
            "adebench score exceeds category bounds (25/10/10/10 = 55)".to_owned(),
        ));
    }

    let total_pts = sample.door_pts + sample.updates_pts + sample.time_pts + sample.abstention_pts;
    let mut findings = Vec::new();
    let rank = AssuranceRank::ScopedExecutedClean;

    if sample.used_llm_judge {
        findings.push(make_finding(
            "ADEBENCH-LLM-JUDGE-BANNED",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::OracleDefect,
            "adebench",
            "adebench scoring prohibits LLM judges (Bucket D token match only)".to_owned(),
        ));
    }
    if total_pts < sample.min_total_pts {
        findings.push(make_finding(
            "ADEBENCH-SCORE-BELOW-MIN",
            EvidenceTier::DynamicTest,
            rank,
            FailureAttribution::CodeDefect,
            "adebench",
            format!(
                "adebench total {total_pts}/{ADEBENCH_MAX_TOTAL_PTS} below minimum {}",
                sample.min_total_pts
            ),
        ));
    }

    let sample_bytes = serde_json::to_vec(sample)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize adebench sample: {e}")))?;
    let evidence_digest = deterministic_digest(b"srx.verify.bench.adebench/v1", &sample_bytes);
    let attribution_on_fail = findings
        .first()
        .map_or(FailureAttribution::CodeDefect, |f| f.attribution);
    let summary = if findings.is_empty() {
        format!("adebench passed: {total_pts}/{ADEBENCH_MAX_TOTAL_PTS} pts")
    } else {
        format!("adebench failed with {} violation(s)", findings.len())
    };
    let mut metadata = BTreeMap::new();
    metadata.insert("suite".to_owned(), "adebench".to_owned());
    metadata.insert("door_pts".to_owned(), sample.door_pts.to_string());
    metadata.insert("updates_pts".to_owned(), sample.updates_pts.to_string());
    metadata.insert("time_pts".to_owned(), sample.time_pts.to_string());
    metadata.insert(
        "abstention_pts".to_owned(),
        sample.abstention_pts.to_string(),
    );
    metadata.insert("total_pts".to_owned(), total_pts.to_string());
    metadata.insert("max_pts".to_owned(), ADEBENCH_MAX_TOTAL_PTS.to_string());

    Ok(build_report(ReportParams {
        verifier_id: "srx-verify-bench-adebench",
        lane: sample.lane,
        tier: EvidenceTier::DynamicTest,
        change_id: sample.change_id,
        tree_oid: sample.tree_oid,
        tree_sha384: sample.tree_sha384,
        eval_utc: sample.eval_utc.clone(),
        duration_ms: sample.duration_ms,
        recorded_ns: sample.recorded_ns,
        rule_pack_sha256: deterministic_digest(b"srx.verify.rule.adebench/v1", b"55pt"),
        lane_config_sha256: deterministic_digest(
            b"srx.verify.bench.adebench.cfg/v1",
            &sample.min_total_pts.to_be_bytes(),
        ),
        evidence_digest,
        assurance_rank: rank,
        findings,
        attribution_on_fail,
        summary,
        metadata,
    }))
}

/// Evaluates an out-of-process `Miri` run over an allowed `unsafe` leaf crate (`V-TEST-10`).
///
/// Stacked Borrows errors fail closed; Tree Borrows warnings are recorded as non-blocking advisory output.
pub fn evaluate_miri_boundary(sample: &MiriBoundarySample) -> Result<VerifyReport, VerifyError> {
    validate_eval_utc(&sample.eval_utc)?;
    if !ALLOWED_UNSAFE_LEAF_CRATES.contains(&sample.crate_name.as_str()) {
        return Err(VerifyError::InvalidInput(format!(
            "crate '{}' is not in ALLOWED_UNSAFE_LEAF_CRATES",
            sample.crate_name
        )));
    }

    let ub_detected = sample.stacked_borrows_exit_code != 0
        || sample
            .stacked_borrows_stderr
            .contains("Undefined Behavior:")
        || sample.stacked_borrows_stderr.contains("Stacked Borrows");

    let mut findings = Vec::new();
    let rank = AssuranceRank::DeterministicProof;
    if ub_detected {
        let lines: Vec<&str> = sample
            .stacked_borrows_stderr
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        let detail = lines
            .iter()
            .copied()
            .find(|line| {
                line.contains("Undefined Behavior:")
                    || line.contains("unsupported operation:")
                    || line.contains("error[")
                    || line.contains("FAILED")
                    || line.starts_with("error:")
            })
            .or_else(|| lines.first().copied())
            .unwrap_or("non-zero Stacked Borrows exit code");
        findings.push(make_finding(
            "MIRI-STACKED-BORROWS-UB",
            EvidenceTier::BoundedProof,
            rank,
            FailureAttribution::CodeDefect,
            &sample.crate_name,
            format!(
                "Stacked Borrows failed on {} (exit {}): {detail}",
                sample.crate_name, sample.stacked_borrows_exit_code
            ),
        ));
    }

    let sample_bytes = serde_json::to_vec(sample)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize miri sample: {e}")))?;
    let evidence_digest = deterministic_digest(b"srx.verify.miri/v1", &sample_bytes);
    let summary = if ub_detected {
        format!("Miri Stacked Borrows violation in {}", sample.crate_name)
    } else {
        format!(
            "Miri Stacked Borrows clean for {} ({} advisory Tree Borrows warning(s))",
            sample.crate_name,
            sample.tree_borrows_advisory_warnings.len()
        )
    };

    let mut metadata = BTreeMap::new();
    metadata.insert("crate_name".to_owned(), sample.crate_name.clone());
    metadata.insert(
        "stacked_borrows_exit_code".to_owned(),
        sample.stacked_borrows_exit_code.to_string(),
    );
    metadata.insert(
        "tree_borrows_advisory_count".to_owned(),
        sample.tree_borrows_advisory_warnings.len().to_string(),
    );
    if !sample.tree_borrows_advisory_warnings.is_empty() {
        let mut joined = sample.tree_borrows_advisory_warnings.join(" | ");
        if joined.len() > MAX_ADVISORY_JOINED_BYTES {
            let mut cut = MAX_ADVISORY_JOINED_BYTES;
            while cut > 0 && !joined.is_char_boundary(cut) {
                cut -= 1;
            }
            joined.truncate(cut);
        }
        metadata.insert("tree_borrows_advisory_warnings".to_owned(), joined);
    }

    Ok(build_report(ReportParams {
        verifier_id: "srx-verify-miri",
        lane: VerifyLane::Lane1,
        tier: EvidenceTier::BoundedProof,
        change_id: sample.change_id,
        tree_oid: sample.tree_oid,
        tree_sha384: sample.tree_sha384,
        eval_utc: sample.eval_utc.clone(),
        duration_ms: sample.duration_ms,
        recorded_ns: sample.recorded_ns,
        rule_pack_sha256: deterministic_digest(b"srx.verify.rule.miri/v1", b"stacked-borrows"),
        lane_config_sha256: deterministic_digest(
            b"srx.verify.miri.cfg/v1",
            sample.crate_name.as_bytes(),
        ),
        evidence_digest,
        assurance_rank: rank,
        findings,
        attribution_on_fail: FailureAttribution::CodeDefect,
        summary,
        metadata,
    }))
}

const MAX_TREE_BORROWS_ADVISORIES: usize = 32;
const MAX_TREE_BORROWS_LINE_BYTES: usize = 256;
const MAX_SAFETY_LOOKBACK_LINES: usize = 8;

/// Finding emitted by [`audit_unsafe_leaf_safety_comments`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsafeSafetyAuditFinding {
    pub crate_name: String,
    pub rel_path: String,
    pub line_no: usize,
    pub rule_id: String,
    pub snippet: String,
}

/// Aggregated report emitted by [`audit_unsafe_leaf_safety_comments`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsafeSafetyAuditReport {
    pub crates_checked: usize,
    pub unsafe_sites_checked: usize,
    pub findings: Vec<UnsafeSafetyAuditFinding>,
}

fn is_unsafe_advisory_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn sanitize_advisory_line(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\x1b' {
            i += 1;
            if i < chars.len() && chars[i] == '[' {
                i += 1;
                while i < chars.len() {
                    let b = chars[i];
                    i += 1;
                    if ('@'..='~').contains(&b) {
                        break;
                    }
                }
            } else if i < chars.len() && chars[i] == ']' {
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\x07' {
                        i += 1;
                        break;
                    }
                    if chars[i] == '\x1b' && i + 1 < chars.len() && chars[i + 1] == '\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else if i < chars.len() {
                i += 1;
            }
            continue;
        }
        if is_unsafe_advisory_char(ch) {
            i += 1;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out.trim().to_owned()
}

/// Extracts bounded advisory Tree Borrows lines from Miri stderr output (`V-TEST-10`).
pub fn extract_tree_borrows_advisories(stderr: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in stderr.lines() {
        let mut capped = sanitize_advisory_line(line);
        if capped.is_empty() {
            continue;
        }
        let lower = capped.to_ascii_lowercase();
        if lower.contains("undefined behavior")
            || lower.contains("tree borrows")
            || lower.contains("warning:")
        {
            if capped.len() > MAX_TREE_BORROWS_LINE_BYTES {
                let mut cut = MAX_TREE_BORROWS_LINE_BYTES;
                while cut > 0 && !capped.is_char_boundary(cut) {
                    cut -= 1;
                }
                capped.truncate(cut);
            }
            out.push(capped);
            if out.len() >= MAX_TREE_BORROWS_ADVISORIES {
                break;
            }
        }
    }
    out
}

fn strip_code_strings_and_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let mut in_str = false;
    let mut escape = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            break;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            out.push(' ');
            continue;
        }
        if ch == '"' {
            in_str = true;
            i += 1;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn is_unsafe_site(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('*') {
        return false;
    }
    let code = strip_code_strings_and_comment(trimmed);
    let c = code.trim();
    if c.is_empty() {
        return false;
    }
    if c.starts_with("#[") || c.starts_with("#![") {
        return false;
    }
    let bytes = c.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ident_char(bytes[i] as char) {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i] as char) {
                i += 1;
            }
            if &c[start..i] == "unsafe" {
                let mut j = i;
                while j < bytes.len() && (bytes[j] as char).is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'{' {
                    return true;
                }
                let prev_non_ws = c[..start].trim_end().as_bytes().last().copied();
                if matches!(prev_non_ws, Some(b':' | b'=' | b'(' | b',' | b'<' | b'>')) {
                    continue;
                }
                let kw_start = j;
                while j < bytes.len() && is_ident_char(bytes[j] as char) {
                    j += 1;
                }
                let kw = &c[kw_start..j];
                if kw == "fn" {
                    let after_fn = c[j..].trim_start();
                    if !after_fn.starts_with('(') {
                        return true;
                    }
                } else if kw == "extern" {
                    let after_extern = c[j..].trim_start();
                    if !after_extern.contains("fn(") && !after_extern.contains("fn (") {
                        return true;
                    }
                } else if matches!(kw, "impl" | "trait" | "static") {
                    return true;
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

fn has_preceding_safety_contract(lines: &[&str], idx: usize) -> bool {
    let mut steps = 0usize;
    let mut cur = idx;
    while cur > 0 && steps < MAX_SAFETY_LOOKBACK_LINES {
        cur -= 1;
        steps += 1;
        let trimmed = lines[cur].trim();
        let is_comment =
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*');
        let lower = trimmed.to_ascii_lowercase();
        if is_comment
            && (lower.contains("safety:")
                || lower.contains("# safety")
                || lower.contains("/* safety:"))
        {
            return true;
        }
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("///")
            || trimmed.starts_with("//")
            || trimmed.ends_with('=')
            || trimmed.starts_with("} else")
            || trimmed.starts_with("else {")
            || trimmed == "&[]"
            || (trimmed.starts_with("let ") && trimmed.ends_with('{'))
        {
            continue;
        }
        break;
    }
    false
}

/// Audits production `unsafe` sites in `files` for allowlist membership and `SAFETY:` contracts.
pub fn audit_unsafe_leaf_safety_comments(
    crate_name: &str,
    files: &[(&str, &str)],
) -> UnsafeSafetyAuditReport {
    let is_allowed = ALLOWED_UNSAFE_LEAF_CRATES.contains(&crate_name);
    let mut unsafe_sites_checked = 0usize;
    let mut findings = Vec::new();

    for (rel_path, source) in files {
        let lines: Vec<&str> = source.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed == "#[cfg(test)]" {
                break;
            }
            if !is_unsafe_site(line) {
                continue;
            }
            unsafe_sites_checked = unsafe_sites_checked.saturating_add(1);
            if !is_allowed {
                findings.push(UnsafeSafetyAuditFinding {
                    crate_name: crate_name.to_owned(),
                    rel_path: (*rel_path).to_owned(),
                    line_no: idx + 1,
                    rule_id: "UNSAFE-FORBIDDEN-CRATE".to_owned(),
                    snippet: trimmed.chars().take(120).collect(),
                });
            } else if !has_preceding_safety_contract(&lines, idx) {
                findings.push(UnsafeSafetyAuditFinding {
                    crate_name: crate_name.to_owned(),
                    rel_path: (*rel_path).to_owned(),
                    line_no: idx + 1,
                    rule_id: "UNSAFE-MISSING-SAFETY-COMMENT".to_owned(),
                    snippet: trimmed.chars().take(120).collect(),
                });
            }
        }
    }

    UnsafeSafetyAuditReport {
        crates_checked: 1,
        unsafe_sites_checked,
        findings,
    }
}

#[cfg(test)]
mod morph_budget_tests {
    use super::*;

    #[test]
    fn display_relative_budget_ms_and_ademark_budget_scale_with_refresh() {
        assert_eq!(display_target_budget_ms(0), 17);
        assert_eq!(display_target_budget_ms(60_000), 17);
        assert_eq!(display_target_budget_ms(120_000), 9);
        assert_eq!(display_target_budget_ms(240_000), 5);
        assert_eq!(display_target_budget_ms(360_000), 5);

        assert_eq!(
            AdemarkBudget::default().max_typing_lag_p95_ms,
            ADEMARK_MAX_TYPING_LAG_P95_MS
        );
        assert_eq!(
            AdemarkBudget::for_display_refresh(60_000).max_typing_lag_p95_ms,
            16
        );
        assert_eq!(
            AdemarkBudget::for_display_refresh(120_000).max_typing_lag_p95_ms,
            9
        );
        assert_eq!(
            AdemarkBudget::for_display_refresh(240_000).max_typing_lag_p95_ms,
            5
        );
        assert_eq!(
            AdemarkBudget::for_display_refresh(360_000).max_typing_lag_p95_ms,
            5
        );
    }

    #[test]
    fn audit_unsafe_leaf_catches_compact_blocks_and_visibility_variants_without_fp() {
        let src = r#"
pub(super) unsafe fn raw_a() {}
pub const unsafe fn raw_b() {}
fn compact() { unsafe{ let _ = 1; } }
fn block_comment() { /* note */ unsafe { let _ = 2; } }
type Cb = unsafe extern "C" fn();
fn fp_type() { let _f: unsafe fn() = todo!(); }
fn benign_name() { let unsafe_sites_checked = 0; let _ = unsafe_sites_checked; }
"#;
        let rep = audit_unsafe_leaf_safety_comments("srx-sandbox-sys", &[("src/lib.rs", src)]);
        assert_eq!(rep.unsafe_sites_checked, 4);
        assert_eq!(rep.findings.len(), 4);
        assert!(
            rep.findings
                .iter()
                .all(|f| f.rule_id == "UNSAFE-MISSING-SAFETY-COMMENT")
        );
    }

    #[test]
    fn audit_unsafe_leaf_rejects_non_comment_safety_spoofing() {
        let spoofed = "let safety: u32 = 1;
let _ = unsafe { safety };
";
        let rep = audit_unsafe_leaf_safety_comments("srx-sandbox-sys", &[("src/lib.rs", spoofed)]);
        assert_eq!(rep.unsafe_sites_checked, 1);
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].rule_id, "UNSAFE-MISSING-SAFETY-COMMENT");
    }

    #[test]
    fn extract_tree_borrows_advisories_strips_ansi_and_unicode_tags() {
        let raw = "\x1b[31merror: Undefined Behavior\x1b[0m in \u{E0061}Tree Borrows\u{202E}\n";
        let lines = extract_tree_borrows_advisories(raw);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0], "error: Undefined Behavior in Tree Borrows");
    }
}
