#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-dream` offline self-refine worker CLI supporting `--self-test`, `--version`, and `--help`.

use srx_dream::{
    CandidateProposal, CandidateProposer, DeterministicVerifier, DreamBudget, DreamError,
    DreamLedger, DreamRunConfig, DreamWorker, RoundContext, StopReason, compute_prompt_digest,
};
use srx_oracle::{
    AuthorView, EvalUtc, HoldoutProbe, LocalOracleBarrier, OracleError, OracleStore, ProbeLiveness,
    ProbeRunOutcome, walk_tree_custody,
};
use srx_proto::{
    AssuranceRank, Bucket, ChangeId, ContentDigest, Disposition, EvidenceTier, Oid, ProtoVersion,
    RepoHashAlgo, Sha384Digest, Verdict, VerificationEnvelope, VerificationStatus, VerifyLane,
};
use srx_verify::{CacheKey, FailureAttribution, VerifyReport};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MAX_SELF_TEST_LEDGER_BYTES: u64 = 64 * 1024;

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn write_new_regular_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600)
            .custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    file.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync {}: {e}", path.display()))
}

fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let link_meta =
        fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return Err(format!(
            "{} must be a regular non-symlink file",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow_flag() | unix_o_nonblock_flag());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let file_meta = file
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !file_meta.file_type().is_file() {
        return Err(format!("opened {} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (file_meta.dev(), file_meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            return Err(format!("{} changed between stat and open", path.display()));
        }
    }
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("{} exceeds {max_bytes} byte limit", path.display()));
    }
    String::from_utf8(buf).map_err(|e| format!("decode {}: {e}", path.display()))
}

fn print_help() {
    println!("srx-dream - Offline self-refine worker for Sharbh");
    println!();
    println!("USAGE:");
    println!("  srx-dream --self-test");
    println!("  srx-dream --help");
    println!("  srx-dream --version");
}

struct SelfTestProposer {
    tree_sha384: Sha384Digest,
    sent: bool,
}

impl CandidateProposer for SelfTestProposer {
    fn propose(&mut self, ctx: &RoundContext) -> Result<Option<CandidateProposal>, DreamError> {
        if self.sent {
            return Ok(None);
        }
        self.sent = true;
        Ok(Some(CandidateProposal {
            candidate_id: "self-test-cand-1".to_owned(),
            round: ctx.round,
            tree_sha384: self.tree_sha384,
            diff_summary: "deterministic self-test candidate".to_owned(),
            prompt_sha256: compute_prompt_digest("private raw prompt omitted from receipts"),
            tokens_consumed: 256,
            wall_ms: 15,
            score_milli: 900,
            metadata: BTreeMap::new(),
        }))
    }
}

struct SelfTestVerifier;

impl DeterministicVerifier for SelfTestVerifier {
    fn verify(&mut self, proposal: &CandidateProposal) -> Result<Vec<VerifyReport>, DreamError> {
        let tree_oid = Oid::from_slice(RepoHashAlgo::Sha256, &[2u8; 32])
            .ok_or_else(|| DreamError::Verifier("invalid tree_oid".to_owned()))?;
        let envelope = VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: *Uuid::now_v7().as_bytes(),
            change_id: ChangeId([1u8; 16]),
            tree_oid,
            pre_tree_sha384: proposal.tree_sha384,
            post_tree_sha384: proposal.tree_sha384,
            bucket: Bucket::Deterministic,
            tier: EvidenceTier::DynamicTest,
            status: VerificationStatus::Verified,
            verdict: Verdict::Pass,
            verifier_id: "srx-dream-self-test".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            eval_utc: "2026-12-21T12:00:00Z".to_owned(),
            duration_ms: 5,
            evidence_digest: ContentDigest([3u8; 32]),
            read_only_verified: true,
            summary: "Bucket D pass".to_owned(),
        };
        Ok(vec![VerifyReport {
            envelope,
            lane: VerifyLane::Lane0,
            assurance_rank: AssuranceRank::ScopedExecutedClean,
            disposition: Disposition::Ship,
            attribution: FailureAttribution::NotApplicable,
            cache_key: CacheKey {
                tree_sha384: proposal.tree_sha384,
                tool_id: "srx-dream-self-test".to_owned(),
                tool_version: env!("CARGO_PKG_VERSION").to_owned(),
                rule_pack_sha256: [4u8; 32],
                lane_config_sha256: [5u8; 32],
            },
            recorded_ns: 1_766_318_400_000_000_000,
            replay_tokens: Vec::new(),
            findings: Vec::new(),
            metadata: BTreeMap::new(),
        }])
    }
}

struct SelfTestOracleProbe;

impl HoldoutProbe for SelfTestOracleProbe {
    fn run_liveness(&self) -> Result<ProbeLiveness, OracleError> {
        Ok(ProbeLiveness {
            detector_id: "dream-self-test-probe".to_owned(),
            detector_version: env!("CARGO_PKG_VERSION").to_owned(),
            clean_control_ok: true,
            planted_positive_ok: true,
        })
    }

    fn run_probe(
        &self,
        _target_root: &Path,
        view: &AuthorView,
    ) -> Result<ProbeRunOutcome, OracleError> {
        let tree_oid = Oid::from_slice(RepoHashAlgo::Sha256, &[2u8; 32]).ok_or_else(|| {
            OracleError::IsolationCheckFailed {
                reason: "invalid tree_oid".to_owned(),
            }
        })?;
        Ok(ProbeRunOutcome {
            bucket: Bucket::Deterministic,
            envelope: VerificationEnvelope {
                schema_version: ProtoVersion::CURRENT,
                envelope_id: *Uuid::now_v7().as_bytes(),
                change_id: ChangeId([1u8; 16]),
                tree_oid,
                pre_tree_sha384: view.candidate_tree_sha384,
                post_tree_sha384: view.candidate_tree_sha384,
                bucket: Bucket::Deterministic,
                tier: EvidenceTier::DynamicTest,
                status: VerificationStatus::Verified,
                verdict: Verdict::Pass,
                verifier_id: "dream-self-test-probe".to_owned(),
                tool_version: env!("CARGO_PKG_VERSION").to_owned(),
                eval_utc: view.eval_utc.0.clone(),
                duration_ms: 2,
                evidence_digest: ContentDigest([6u8; 32]),
                read_only_verified: true,
                summary: "holdout passed".to_owned(),
            },
        })
    }
}

fn run_self_test() -> Result<(), String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "srx-dream-self-test-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir(&dir).map_err(|e| format!("mkdir self-test dir: {e}"))?;
    let tree = dir.join("workspace");
    fs::create_dir(&tree).map_err(|e| format!("mkdir workspace: {e}"))?;
    write_new_regular_nofollow(&tree.join("lib.rs"), b"pub fn ok() -> bool { true }\n")
        .map_err(|e| format!("write lib.rs: {e}"))?;

    let result = (|| -> Result<(), String> {
        let (tree_sha, _) = walk_tree_custody(&tree).map_err(|e| e.to_string())?;
        let now_ns = 1_766_318_400_000_000_000i64;
        let store = Arc::new(
            OracleStore::open(&dir.join("srx-oracle.db"), now_ns).map_err(|e| e.to_string())?,
        );
        store
            .register_budget("dream-suite", [7u8; 16], [8u8; 32], 4, now_ns)
            .map_err(|e| e.to_string())?;
        let barrier =
            LocalOracleBarrier::new(tree.clone(), Arc::clone(&store), SelfTestOracleProbe);
        let ledger_path = dir.join("dream.jsonl");
        let ledger = DreamLedger::open(&ledger_path).map_err(|e| e.to_string())?;

        let mut worker = DreamWorker::new(
            SelfTestProposer {
                tree_sha384: tree_sha,
                sent: false,
            },
            SelfTestVerifier,
            barrier,
            Some(ledger),
        );
        let summary = worker
            .run(&DreamRunConfig {
                run_id: [9u8; 16],
                task_id: "self-test".to_owned(),
                suite_id: "dream-suite".to_owned(),
                eval_utc: EvalUtc("2026-12-21T12:00:00Z".to_owned()),
                budget: DreamBudget::default(),
            })
            .map_err(|e| e.to_string())?;
        if summary.stop_reason != StopReason::Admitted {
            return Err(format!("unexpected stop reason: {:?}", summary.stop_reason));
        }

        let ledger_text = read_regular_utf8_capped(&ledger_path, MAX_SELF_TEST_LEDGER_BYTES)
            .map_err(|e| format!("read ledger: {e}"))?;
        if ledger_text.contains("private raw prompt") {
            return Err("raw prompt leaked into dream ledger".to_owned());
        }
        let recovered = DreamLedger::open(&ledger_path)
            .map_err(|e| e.to_string())?
            .recover()
            .map_err(|e| e.to_string())?;
        if recovered.last_admitted_candidate.as_deref() != Some("self-test-cand-1") {
            return Err("ledger recovery lost admitted candidate".to_owned());
        }

        println!("srx-dream self-test: airgap=pass bucket_d=pass oracle=pass ledger=pass");
        Ok(())
    })();

    let _ = fs::remove_dir_all(&dir);
    result
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["--self-test"] => match run_self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("srx-dream self-test failed: {err}");
                ExitCode::FAILURE
            }
        },
        ["--version" | "-V"] => {
            println!("srx-dream {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [] | ["--help" | "-h"] => {
            print_help();
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("invalid arguments: {}", refs.join(" "));
            print_help();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_file_helpers_enforce_cap_and_reject_symlinks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-dream-cli-helpers-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let sample = dir.join("sample.txt");
        write_new_regular_nofollow(&sample, b"hello\n").unwrap_or_else(|e| panic!("write: {e}"));
        assert!(write_new_regular_nofollow(&sample, b"dup").is_err());

        let text = read_regular_utf8_capped(&sample, 64).unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(text, "hello\n");
        assert!(read_regular_utf8_capped(&sample, 3).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&sample, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(read_regular_utf8_capped(&link, 64).is_err());
            assert!(write_new_regular_nofollow(&link, b"nope").is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
