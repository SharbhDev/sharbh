#![forbid(unsafe_code)]

//! Phase 1.5 distributed speculative decoding gate and stateless token-frontier failover
//! (`ADR-0022`, Leviathan et al. `2211.17192v2`).
//!
//! Pure integer basis-point arithmetic with zero `iroh` or `candle` dependencies so both
//! default `srx-llm` and `--features local-infer` share identical admission and replay rules.

use serde::{Deserialize, Serialize};
use srx_proto::{EgressTier, HoldReason, TokenFrontierSnapshot};
use std::collections::BTreeSet;
use std::path::{Component, Path};

/// Basis-point denominator representing `1.0` (`100.00%`).
pub const BPS_ONE: u32 = 10_000;

/// Fixed byte length of the `sharbh/mesh/1` (`SRXM`) binary frame header.
pub const SRXM_HEADER_LEN: usize = 12;

/// `SRXM` `SpecDraftVerify` flag requesting stochastic Leviathan bps rejection sampling.
pub const SPEC_FLAG_VERIFY_BATCH: u16 = 0;

/// `SRXM` `SpecDraftVerify` reply flag indicating success.
pub const SPEC_FLAG_OK: u16 = 1;

/// `SRXM` `SpecDraftVerify` flag carrying a [`TokenFrontierSnapshot`] init or failover replay.
pub const SPEC_FLAG_FRONTIER_SYNC: u16 = 2;

/// `SRXM` `SpecDraftVerify` flag requesting greedy exact-match speculative verification.
pub const SPEC_FLAG_VERIFY_GREEDY: u16 = 3;

const SPEC_READ_CHUNK_BYTES: usize = 16 * 1024;

/// Framed `SRXM` `SpecDraftVerify` (`0x07`) message used on local UDS worker sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrxmSpecFrame {
    pub flags: u16,
    pub payload: Vec<u8>,
}

/// Writes one `SRXM` `SpecDraftVerify` (`0x07`) frame to `writer`, enforcing the `64 KiB` cap.
pub fn write_spec_srxm_frame<W: std::io::Write>(
    writer: &mut W,
    frame: &SrxmSpecFrame,
) -> Result<(), String> {
    if frame.payload.len() > srx_proto::MAX_SPEC_DRAFT_FRAME_BYTES {
        return Err(format!(
            "spec frame payload {} exceeds cap {}",
            frame.payload.len(),
            srx_proto::MAX_SPEC_DRAFT_FRAME_BYTES
        ));
    }
    let len_u32 =
        u32::try_from(frame.payload.len()).map_err(|_| "spec frame length overflow".to_owned())?;
    let mut header = [0u8; SRXM_HEADER_LEN];
    header[0..4].copy_from_slice(&srx_proto::MESH_FRAME_MAGIC);
    header[4] = srx_proto::MESH_FRAME_VERSION;
    header[5] = srx_proto::MeshFrameKind::SpecDraftVerify as u8;
    header[6..8].copy_from_slice(&frame.flags.to_be_bytes());
    header[8..12].copy_from_slice(&len_u32.to_be_bytes());
    writer
        .write_all(&header)
        .map_err(|e| format!("write spec frame header: {e}"))?;
    if !frame.payload.is_empty() {
        writer
            .write_all(&frame.payload)
            .map_err(|e| format!("write spec frame payload: {e}"))?;
    }
    writer.flush().map_err(|e| format!("flush spec frame: {e}"))
}

/// Reads one `SRXM` `SpecDraftVerify` (`0x07`) frame from `reader` with bounded chunked reads.
pub fn read_spec_srxm_frame<R: std::io::Read>(reader: &mut R) -> Result<SrxmSpecFrame, String> {
    let mut header = [0u8; SRXM_HEADER_LEN];
    reader
        .read_exact(&mut header)
        .map_err(|e| format!("read spec frame header: {e}"))?;
    if header[0..4] != srx_proto::MESH_FRAME_MAGIC {
        return Err("invalid spec frame magic".to_owned());
    }
    if header[4] != srx_proto::MESH_FRAME_VERSION {
        return Err(format!("unsupported spec frame version {}", header[4]));
    }
    if header[5] != srx_proto::MeshFrameKind::SpecDraftVerify as u8 {
        return Err(format!(
            "unexpected spec frame kind {:#04x}: expected SpecDraftVerify",
            header[5]
        ));
    }
    let flags = u16::from_be_bytes([header[6], header[7]]);
    let payload_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    if payload_len > srx_proto::MAX_SPEC_DRAFT_FRAME_BYTES {
        return Err(format!(
            "spec frame payload {payload_len} exceeds cap {}",
            srx_proto::MAX_SPEC_DRAFT_FRAME_BYTES
        ));
    }
    let mut payload = Vec::with_capacity(payload_len.min(SPEC_READ_CHUNK_BYTES));
    let mut remaining = payload_len;
    let mut chunk = [0u8; SPEC_READ_CHUNK_BYTES];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        reader
            .read_exact(&mut chunk[..want])
            .map_err(|e| format!("read spec frame payload: {e}"))?;
        payload.extend_from_slice(&chunk[..want]);
        remaining -= want;
    }
    Ok(SrxmSpecFrame { flags, payload })
}

/// Generates deterministic SplitMix64 uniform draws in `1..=10_000` bps for one draft round.
///
/// Using `1..=10_000` avoids falsely accepting a zero-probability draft token (`p == 0 && q > 0`).
pub fn deterministic_spec_draws_bps(
    session_id: &[u8; 16],
    round_seq: u32,
    count: usize,
) -> Vec<u16> {
    let mut lo_bytes = [0u8; 8];
    let mut hi_bytes = [0u8; 8];
    lo_bytes.copy_from_slice(&session_id[..8]);
    hi_bytes.copy_from_slice(&session_id[8..]);
    let mut state = u64::from_le_bytes(lo_bytes)
        ^ u64::from_le_bytes(hi_bytes).rotate_left(17)
        ^ u64::from(round_seq).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ 0xD1B5_4A32_D192_ED03;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let bps = (1 + (z % u64::from(BPS_ONE))) as u16;
        out.push(bps);
    }
    out
}

/// Configuration governing Phase 1.5 speculative decoding admission and break-even checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpeculativeGateConfig {
    pub draft_tok_per_s: u32,
    pub target_local_tok_per_s: u32,
    pub verifier_batch_ms: u32,
    pub max_draft_len: u16,
    pub expected_acceptance_bps: u16,
    pub max_rtt_ms: u32,
}

impl Default for SpeculativeGateConfig {
    fn default() -> Self {
        Self {
            draft_tok_per_s: 80,
            target_local_tok_per_s: 12,
            verifier_batch_ms: 25,
            max_draft_len: 8,
            expected_acceptance_bps: 7_000,
            max_rtt_ms: 150,
        }
    }
}

/// Fail-closed reason speculative offloading is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeculativeRejectReason {
    AirgapForbidden,
    TokenizerMismatch,
    RttExceedsBreakEven,
    InvalidConfig,
}

/// Outcome of the Phase 1.5 speculative decoding admission gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpeculativeAdmission {
    Admit {
        expected_speedup_bps: u32,
        draft_len: u16,
    },
    Reject {
        reason: SpeculativeRejectReason,
    },
}

/// Evaluates whether speculative draft-verify offload beats local target decoding.
pub fn check_speculative_admission(
    egress: EgressTier,
    local_tokenizer_sha256: &[u8; 32],
    remote_tokenizer_sha256: &[u8; 32],
    rtt_ms: u32,
    cfg: &SpeculativeGateConfig,
) -> SpeculativeAdmission {
    if egress == EgressTier::AirgapLocal {
        return SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::AirgapForbidden,
        };
    }
    if local_tokenizer_sha256 == &[0u8; 32]
        || remote_tokenizer_sha256 == &[0u8; 32]
        || local_tokenizer_sha256 != remote_tokenizer_sha256
    {
        return SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::TokenizerMismatch,
        };
    }
    if cfg.draft_tok_per_s == 0
        || cfg.target_local_tok_per_s == 0
        || cfg.max_draft_len == 0
        || u32::from(cfg.expected_acceptance_bps) > BPS_ONE
    {
        return SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::InvalidConfig,
        };
    }
    if rtt_ms > cfg.max_rtt_ms {
        return SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::RttExceedsBreakEven,
        };
    }

    // Expected accepted tokens per round in bps: draft_len * acceptance_bps + 1 bonus token.
    let expected_accepted_bps = u32::from(cfg.max_draft_len)
        .saturating_mul(u32::from(cfg.expected_acceptance_bps))
        .saturating_add(BPS_ONE);
    let draft_ms = u32::from(cfg.max_draft_len)
        .saturating_mul(1_000)
        .checked_div(cfg.draft_tok_per_s)
        .unwrap_or(1)
        .max(1);
    let round_ms = draft_ms
        .saturating_add(rtt_ms)
        .saturating_add(cfg.verifier_batch_ms)
        .max(1);

    // Compare expected remote speculative rate against local baseline in basis points.
    let denom = u64::from(round_ms).saturating_mul(u64::from(cfg.target_local_tok_per_s));
    let numer = u64::from(expected_accepted_bps).saturating_mul(1_000);
    let expected_speedup_bps = u32::try_from(numer / denom).unwrap_or(u32::MAX);

    if expected_speedup_bps > BPS_ONE {
        SpeculativeAdmission::Admit {
            expected_speedup_bps,
            draft_len: cfg.max_draft_len,
        }
    } else {
        SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::RttExceedsBreakEven,
        }
    }
}

/// Applies exact Leviathan et al. (`2211.17192v2`) rejection sampling in integer basis points.
///
/// Returns `(accepted_draft_count, bonus_token)` stopping at the first rejected draft token.
pub fn verify_draft_tokens_bps(
    draft_tokens: &[u32],
    draft_probs_bps: &[u16],
    target_probs_bps: &[u16],
    bonus_token: Option<u32>,
    uniform_draws_bps: &[u16],
) -> Result<(u16, Option<u32>), String> {
    let n = draft_tokens.len();
    if n > usize::from(u16::MAX) {
        return Err("draft_tokens length exceeds u16::MAX".to_owned());
    }
    if draft_probs_bps.len() != n || target_probs_bps.len() != n || uniform_draws_bps.len() != n {
        return Err("speculative verifier slice lengths must match draft_tokens".to_owned());
    }
    let mut accepted: u16 = 0;
    for i in 0..n {
        let q = u32::from(draft_probs_bps[i]);
        let p = u32::from(target_probs_bps[i]);
        let u = u32::from(uniform_draws_bps[i]);
        if q > BPS_ONE || p > BPS_ONE || u > BPS_ONE {
            return Err("probability and uniform draw basis points must be <= 10000".to_owned());
        }
        // A token with zero target probability must never be accepted, even if q == 0 or u == 0.
        let accept = if p == 0 {
            false
        } else if p >= q {
            true
        } else {
            u.saturating_mul(q) <= p.saturating_mul(BPS_ONE)
        };
        if accept {
            accepted = accepted.saturating_add(1);
        } else {
            return Ok((accepted, bonus_token));
        }
    }
    Ok((accepted, bonus_token))
}

/// Builds a contiguous `[prompt || emitted[0..t]]` replay vector for stateless peer failover.
pub fn build_frontier_replay(
    snapshot: &TokenFrontierSnapshot,
    replacement_tokenizer_sha256: &[u8; 32],
    max_context_tokens: usize,
) -> Result<Vec<u32>, HoldReason> {
    if snapshot.session_id == [0u8; 16]
        || snapshot.tokenizer_sha256 == [0u8; 32]
        || replacement_tokenizer_sha256 == &[0u8; 32]
        || &snapshot.tokenizer_sha256 != replacement_tokenizer_sha256
    {
        return Err(HoldReason::PolicyDenied);
    }
    let total = snapshot
        .prompt_tokens
        .len()
        .checked_add(snapshot.emitted_tokens.len())
        .ok_or(HoldReason::TransferCapExceeded)?;
    if total > max_context_tokens {
        return Err(HoldReason::TransferCapExceeded);
    }
    let mut replay = Vec::with_capacity(total);
    replay.extend_from_slice(&snapshot.prompt_tokens);
    replay.extend_from_slice(&snapshot.emitted_tokens);
    Ok(replay)
}

/// Hard upper bound on fallback verifier peers accepted by [`build_fleet_spec_plan`].
pub const MAX_FLEET_VERIFIERS: usize = 8;

/// One paired remote target verifier node in a Phase 1.5 speculative decoding plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetVerifierSpec {
    pub name: String,
    pub device: String,
}

/// Options governing [`build_fleet_spec_plan`] admission checks and emitted CLI commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecPlanOptions {
    pub draft_path: String,
    pub target_path: String,
    pub draft_device: String,
    pub context_tokens: u32,
    pub kv_quant: crate::fit::KvQuantMode,
    pub egress: EgressTier,
    pub rtt_ms: u32,
    pub gate: SpeculativeGateConfig,
    pub greedy: bool,
    pub sock_dir: String,
    pub state_dir: String,
}

/// Per-verifier socket assignment and ready-to-run commands inside [`FleetSpecPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecVerifierAssignment {
    pub node: String,
    pub device: String,
    pub spec_sock: String,
    pub proxy_sock: String,
    pub serve_verify_argv: Vec<String>,
    pub mesh_argv: Vec<String>,
}

/// Complete Phase 1.5 distributed speculative decoding plan emitted by `srx-llm spec-plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetSpecPlan {
    pub draft_path: String,
    pub target_path: String,
    pub draft_arch: String,
    pub target_arch: String,
    pub tokenizer_sha256: String,
    pub egress: String,
    pub rtt_ms: u32,
    pub draft_len: u16,
    pub expected_speedup_bps: u32,
    pub context_tokens: u32,
    pub kv_quant: String,
    pub draft_est_mib: u32,
    pub target_est_mib: u32,
    pub verifiers: Vec<SpecVerifierAssignment>,
    pub coord_mesh_argv: Vec<String>,
    pub spec_run_argv: Vec<String>,
}

const MAX_SPEC_PATH_BYTES: usize = 4_096;
const MAX_VERIFIER_SPEC_BYTES: usize = 128;

fn is_unsafe_spec_char(c: char) -> bool {
    c.is_control() || srx_proto::is_invisible_format(c)
}

fn validate_verifier_fields(name: &str, device: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(
            "invalid verifier name: use 1..=32 ASCII letters, digits, '-' or '_'".to_owned(),
        );
    }
    if device != "cpu" && device != "metal" {
        return Err("invalid verifier device: expected 'cpu' or 'metal'".to_owned());
    }
    Ok(())
}

fn validate_clean_spec_path(
    raw: &str,
    label: &str,
    forbid_equals_and_root: bool,
) -> Result<(), String> {
    if raw.is_empty()
        || raw.len() > MAX_SPEC_PATH_BYTES
        || raw.chars().any(is_unsafe_spec_char)
        || raw.contains('\\')
        || Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!("invalid {label} path"));
    }
    if forbid_equals_and_root && (raw.contains('=') || raw.trim_end_matches('/').is_empty()) {
        return Err(format!("invalid {label} path"));
    }
    Ok(())
}

/// Parses `<name>` or `<name>:<device>` for `srx-llm spec-plan`.
pub fn parse_fleet_verifier_spec(raw: &str) -> Result<FleetVerifierSpec, String> {
    if raw.is_empty() || raw.len() > MAX_VERIFIER_SPEC_BYTES || raw.chars().any(is_unsafe_spec_char)
    {
        return Err("invalid --verifier specification".to_owned());
    }
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 1 && parts.len() != 2 {
        return Err("invalid --verifier specification: expected <name>[:<device>]".to_owned());
    }
    let name = parts[0];
    let device = if parts.len() == 2 {
        parts[1].to_ascii_lowercase()
    } else {
        "cpu".to_owned()
    };
    validate_verifier_fields(name, &device)?;
    Ok(FleetVerifierSpec {
        name: name.to_owned(),
        device,
    })
}

fn spec_egress_label(egress: EgressTier) -> &'static str {
    match egress {
        EgressTier::AirgapLocal => "airgap-local",
        EgressTier::LanVpnMesh => "lan-vpn-mesh",
        EgressTier::InternetRelay => "internet-relay",
    }
}

fn spec_kv_label(kv_quant: crate::fit::KvQuantMode) -> &'static str {
    match kv_quant {
        crate::fit::KvQuantMode::F16 => "f16",
        crate::fit::KvQuantMode::Q8_0 => "q8_0",
        crate::fit::KvQuantMode::Q4_0 => "q4_0",
    }
}

fn format_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Builds a fail-closed Phase 1.5 distributed speculative decoding plan with failover proxies.
pub fn build_fleet_spec_plan(
    draft_header: &crate::fit::GgufHeaderSummary,
    target_header: &crate::fit::GgufHeaderSummary,
    draft_tok_sha: &[u8; 32],
    target_tok_sha: &[u8; 32],
    verifiers: &[FleetVerifierSpec],
    opts: &SpecPlanOptions,
) -> Result<FleetSpecPlan, String> {
    let (expected_speedup_bps, draft_len) = match check_speculative_admission(
        opts.egress,
        draft_tok_sha,
        target_tok_sha,
        opts.rtt_ms,
        &opts.gate,
    ) {
        SpeculativeAdmission::Admit {
            expected_speedup_bps,
            draft_len,
        } => (expected_speedup_bps, draft_len),
        SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::AirgapForbidden,
        } => return Err("speculative offload rejected under airgap-local egress".to_owned()),
        SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::TokenizerMismatch,
        } => return Err("draft and target tokenizer SHA-256 digests do not match".to_owned()),
        SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::RttExceedsBreakEven,
        } => {
            return Err(format!(
                "RTT {} ms exceeds speculative break-even threshold",
                opts.rtt_ms
            ));
        }
        SpeculativeAdmission::Reject {
            reason: SpeculativeRejectReason::InvalidConfig,
        } => return Err("invalid speculative gate configuration".to_owned()),
    };

    if verifiers.is_empty() {
        return Err("spec-plan requires at least 1 --verifier entry".to_owned());
    }
    if verifiers.len() > MAX_FLEET_VERIFIERS {
        return Err(format!(
            "spec-plan verifier count {} exceeds cap {MAX_FLEET_VERIFIERS}",
            verifiers.len()
        ));
    }
    if opts.context_tokens == 0 {
        return Err("--ctx must be > 0".to_owned());
    }
    if opts.draft_device != "cpu" && opts.draft_device != "metal" {
        return Err(format!(
            "invalid --draft-device '{}': expected 'cpu' or 'metal'",
            opts.draft_device
        ));
    }
    validate_clean_spec_path(&opts.draft_path, "--draft-gguf", false)?;
    validate_clean_spec_path(&opts.target_path, "--target-gguf", false)?;
    validate_clean_spec_path(&opts.sock_dir, "--sock-dir", true)?;
    validate_clean_spec_path(&opts.state_dir, "--state-dir", true)?;

    let mut seen_names = BTreeSet::new();
    for v in verifiers {
        validate_verifier_fields(&v.name, &v.device)?;
        if !seen_names.insert(v.name.as_str()) {
            return Err("duplicate verifier name".to_owned());
        }
    }

    let draft_est_mib = crate::fit::predict_fit_from_summary_with_kv_quant(
        draft_header,
        opts.context_tokens,
        u32::MAX,
        opts.kv_quant,
    )
    .total_mib;
    let target_est_mib = crate::fit::predict_fit_from_summary_with_kv_quant(
        target_header,
        opts.context_tokens,
        u32::MAX,
        opts.kv_quant,
    )
    .total_mib;

    let egress_str = spec_egress_label(opts.egress);
    let kv_flag = spec_kv_label(opts.kv_quant);
    let sock_dir = opts.sock_dir.trim_end_matches('/');
    let state_dir = opts.state_dir.trim_end_matches('/');

    let mut coord_mesh_argv = vec![
        "srx-mesh".to_owned(),
        "--store-dir".to_owned(),
        format!("{state_dir}/coord/store"),
        "--data-dir".to_owned(),
        format!("{state_dir}/coord/data"),
        "--staging-dir".to_owned(),
        format!("{state_dir}/coord/staging"),
        "--egress".to_owned(),
        egress_str.to_owned(),
    ];
    let mut spec_run_argv = vec![
        "srx-llm".to_owned(),
        "spec-run".to_owned(),
        "--draft-gguf".to_owned(),
        opts.draft_path.clone(),
    ];
    let mut assignments = Vec::with_capacity(verifiers.len());

    for v in verifiers {
        let spec_sock = format!("{sock_dir}/{}-verify.sock", v.name);
        let proxy_sock = format!("{sock_dir}/spec-proxy-{}.sock", v.name);
        let addr_file = format!("{state_dir}/{}/endpoint_addr.json", v.name);

        let serve_verify_argv = vec![
            "srx-llm".to_owned(),
            "serve-verify".to_owned(),
            "--gguf".to_owned(),
            opts.target_path.clone(),
            "--spec-sock".to_owned(),
            spec_sock.clone(),
            "--device".to_owned(),
            v.device.clone(),
            "--max-ctx".to_owned(),
            opts.context_tokens.to_string(),
            "--kv-quant".to_owned(),
            kv_flag.to_owned(),
        ];
        let mesh_argv = vec![
            "srx-mesh".to_owned(),
            "--store-dir".to_owned(),
            format!("{state_dir}/{}/store", v.name),
            "--data-dir".to_owned(),
            format!("{state_dir}/{}/data", v.name),
            "--staging-dir".to_owned(),
            format!("{state_dir}/{}/staging", v.name),
            "--egress".to_owned(),
            egress_str.to_owned(),
            "--spec-sock".to_owned(),
            spec_sock.clone(),
            "--allow-peer".to_owned(),
            "<coord-endpoint-id>".to_owned(),
        ];

        coord_mesh_argv.push("--allow-peer".to_owned());
        coord_mesh_argv.push(format!("<{}-endpoint-id>", v.name));
        coord_mesh_argv.push("--spec-proxy".to_owned());
        coord_mesh_argv.push(format!("{proxy_sock}={addr_file}"));

        spec_run_argv.push("--spec-sock".to_owned());
        spec_run_argv.push(proxy_sock.clone());

        assignments.push(SpecVerifierAssignment {
            node: v.name.clone(),
            device: v.device.clone(),
            spec_sock,
            proxy_sock,
            serve_verify_argv,
            mesh_argv,
        });
    }

    spec_run_argv.extend([
        "--prompt".to_owned(),
        "<prompt>".to_owned(),
        "--draft-len".to_owned(),
        draft_len.to_string(),
        "--device".to_owned(),
        opts.draft_device.clone(),
        "--max-ctx".to_owned(),
        opts.context_tokens.to_string(),
        "--kv-quant".to_owned(),
        kv_flag.to_owned(),
    ]);
    if opts.greedy {
        spec_run_argv.push("--greedy".to_owned());
    }

    Ok(FleetSpecPlan {
        draft_path: opts.draft_path.clone(),
        target_path: opts.target_path.clone(),
        draft_arch: draft_header.architecture.clone(),
        target_arch: target_header.architecture.clone(),
        tokenizer_sha256: format_hex_32(draft_tok_sha),
        egress: egress_str.to_owned(),
        rtt_ms: opts.rtt_ms,
        draft_len,
        expected_speedup_bps,
        context_tokens: opts.context_tokens,
        kv_quant: opts.kv_quant.as_str().to_owned(),
        draft_est_mib,
        target_est_mib,
        verifiers: assignments,
        coord_mesh_argv,
        spec_run_argv,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        FleetVerifierSpec, SpecPlanOptions, SpeculativeAdmission, SpeculativeGateConfig,
        SpeculativeRejectReason, build_fleet_spec_plan, build_frontier_replay,
        check_speculative_admission, parse_fleet_verifier_spec, verify_draft_tokens_bps,
    };
    use crate::fit::{GgufHeaderSummary, KvQuantMode};
    use srx_proto::{EgressTier, HoldReason, TokenFrontierSnapshot};

    fn sample_header() -> GgufHeaderSummary {
        GgufHeaderSummary {
            version: 3,
            tensor_count: 10,
            file_size_bytes: 1024 * 1024,
            architecture: "llama".to_owned(),
            name: Some("sample".to_owned()),
            file_type: None,
            quant_label: "Q4_K_M".to_owned(),
            block_count: Some(2),
            embedding_length: Some(256),
            head_count: Some(4),
            head_count_kv: Some(4),
            key_length: Some(64),
            context_length: Some(4096),
            expert_count: None,
            expert_used_count: None,
            sliding_window: None,
            sliding_window_pattern: None,
        }
    }

    fn sample_opts() -> SpecPlanOptions {
        SpecPlanOptions {
            draft_path: "/models/draft.gguf".to_owned(),
            target_path: "/models/target.gguf".to_owned(),
            draft_device: "cpu".to_owned(),
            context_tokens: 2048,
            kv_quant: KvQuantMode::Q8_0,
            egress: EgressTier::LanVpnMesh,
            rtt_ms: 5,
            gate: SpeculativeGateConfig::default(),
            greedy: true,
            sock_dir: "/tmp/srx-spec-sock".to_owned(),
            state_dir: "/tmp/srx-spec-state".to_owned(),
        }
    }

    #[test]
    fn fleet_spec_plan_and_verifier_parser_fail_closed() {
        let h = sample_header();
        let tok = [0x11u8; 32];
        let base_v = [FleetVerifierSpec {
            name: "node-1".to_owned(),
            device: "cpu".to_owned(),
        }];
        assert!(build_fleet_spec_plan(&h, &h, &tok, &tok, &base_v, &sample_opts()).is_ok());

        for bad_v in [
            FleetVerifierSpec {
                name: "../evil".to_owned(),
                device: "cpu".to_owned(),
            },
            FleetVerifierSpec {
                name: "node=1".to_owned(),
                device: "cpu".to_owned(),
            },
            FleetVerifierSpec {
                name: "node-1".to_owned(),
                device: "cuda".to_owned(),
            },
        ] {
            assert!(build_fleet_spec_plan(&h, &h, &tok, &tok, &[bad_v], &sample_opts()).is_err());
        }

        let bad_sock = SpecPlanOptions {
            sock_dir: "/tmp/a=b".to_owned(),
            ..sample_opts()
        };
        assert!(build_fleet_spec_plan(&h, &h, &tok, &tok, &base_v, &bad_sock).is_err());

        let bad_state = SpecPlanOptions {
            state_dir: "/".to_owned(),
            ..sample_opts()
        };
        assert!(build_fleet_spec_plan(&h, &h, &tok, &tok, &base_v, &bad_state).is_err());

        let bad_bidi = SpecPlanOptions {
            draft_path: "/models/a\u{202E}b.gguf".to_owned(),
            ..sample_opts()
        };
        assert!(build_fleet_spec_plan(&h, &h, &tok, &tok, &base_v, &bad_bidi).is_err());

        let bad_backslash = SpecPlanOptions {
            target_path: "a\\..\\b.gguf".to_owned(),
            ..sample_opts()
        };
        assert!(build_fleet_spec_plan(&h, &h, &tok, &tok, &base_v, &bad_backslash).is_err());

        for raw in [
            "secret\u{E0061}node:cpu".to_owned(),
            "a".repeat(200),
            "bad\u{202E}name".to_owned(),
        ] {
            let err = parse_fleet_verifier_spec(&raw).err().unwrap_or_default();
            assert!(!err.contains(&raw));
        }
    }

    #[test]
    fn rejects_zero_target_prob_tokens_and_zero_digests() -> Result<(), String> {
        // Zero target probability must never be accepted, even when q == 0 or u == 0.
        let (acc_zero_q, _) = verify_draft_tokens_bps(&[1], &[0], &[0], Some(9), &[0])?;
        assert_eq!(acc_zero_q, 0);

        let (acc_zero_u, _) = verify_draft_tokens_bps(&[1], &[5_000], &[0], Some(9), &[0])?;
        assert_eq!(acc_zero_u, 0);

        let zero = [0u8; 32];
        assert_eq!(
            check_speculative_admission(
                EgressTier::LanVpnMesh,
                &zero,
                &zero,
                2,
                &SpeculativeGateConfig::default(),
            ),
            SpeculativeAdmission::Reject {
                reason: SpeculativeRejectReason::TokenizerMismatch,
            }
        );

        let zero_tok_snap = TokenFrontierSnapshot {
            session_id: [1u8; 16],
            tokenizer_sha256: zero,
            prompt_tokens: vec![1],
            emitted_tokens: vec![2],
        };
        assert_eq!(
            build_frontier_replay(&zero_tok_snap, &zero, 16),
            Err(HoldReason::PolicyDenied)
        );

        let zero_sess_snap = TokenFrontierSnapshot {
            session_id: [0u8; 16],
            tokenizer_sha256: [0xAB; 32],
            prompt_tokens: vec![1],
            emitted_tokens: vec![2],
        };
        assert_eq!(
            build_frontier_replay(&zero_sess_snap, &[0xAB; 32], 16),
            Err(HoldReason::PolicyDenied)
        );
        Ok(())
    }
}
