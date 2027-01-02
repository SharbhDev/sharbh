#![forbid(unsafe_code)]

//! Pure-Rust CLI for zero-RF air-gap diagnostics and `.srx-depot/` offline bundles (`ADR-0017`).

use clap::Subcommand;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest as _, Sha256};
use srx_policy::{
    ActionRisk, AgentMode, AirgapEvalAttrs, AutonomyMode, CedarPolicyEngine, ContentDigest,
    DeclassificationReceipt, EgressTier, ExportScanClass, HostRadioAdvisory, PolicyContext,
    PolicyRequest, PolicyVerdict, QuarantineLane, SandboxTier, ScrubStatus, SessionId, SurfaceKind,
    TrustRank, is_allowed_hub_spdx,
};
use srx_proto::{AirgapExportReceipt, HubArtifactClass};
use srx_sandbox::{
    HostRadioProbe, StreamingSecretScrubber, has_active_network_route_or_iface,
    probe_host_radio_advisory, run_doctor_probes,
};
use srx_sandbox_sys::pqc::{
    PQC_BUNDLE_DOMAIN, PQC_COMPSIG_SIGN_RAND_BYTES, PQC_COMPSIG_SK_BYTES, PQC_COMPSIG_VK_BYTES,
    PQC_FRONTIER_DOMAIN, compsig_sign, compsig_verify, is_pqc_archive_linked,
};
use srx_store::{ConsumedReceiptRecord, KernelStore, QuarantineImportRecord};
use srx_sys::{
    ConfinedDir, DEPOT_COMPSIG_BYTES, DEPOT_SIG_FILE, DepotInputSpec, DepotManifest,
    DepotSigSigner, DepotSigVerifier, NativeFs, SyncFrontierWaterline, SysError, copy_depot_dir,
    decode_frontier_optical_frames, encode_frontier_optical_frames,
    export_depot_local_with_slice_cap, import_depot_manifest_first, parse_manifest_capped,
    parse_revoked_key_fingerprints,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::Zeroizing;

const DEFAULT_EXPORT_TTL_NS: i64 = 7 * 24 * 3600 * 1_000_000_000;
const SCAN_CHUNK_BYTES: usize = 64 * 1024;
const KERNEL_DB_FILE: &str = "srx-kernel.db";
const DEFAULT_FREE_QUOTA_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_CARGO_LOCK_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
const MAX_FRONTIER_INPUT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_HUMAN_REVIEW_BYTES: u64 = 64 * 1024 * 1024;

const AMBIENT_EGRESS_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SRX_RELAY_URL",
    "SRX_HUB_URL",
    "SRX_UPDATE_CHECK",
    "SRX_OTLP_ENABLED",
];

/// Subcommands under `srx bundle` (`ADR-0017`; no two-pass `verify` command).
#[derive(Debug, Subcommand)]
pub enum BundleCommand {
    /// Scan inputs, seal a local `.srx-depot/` bundle, and copy to media.
    Export {
        /// Destination `.srx-depot/` directory on target media.
        #[arg(long)]
        out: PathBuf,
        /// Input file path to pack (repeatable; optional when `--change` is supplied).
        #[arg(long = "input")]
        inputs: Vec<PathBuf>,
        /// Git commit, branch, or change ID to export via hardened local git.
        #[arg(long)]
        change: Option<String>,
        /// Source Git repository path for `--change` (defaults to current directory).
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Artifact kind for packed inputs (`text`, `diff`, `loro`, `plan`, `sn`, `crate`, `model`, `shulni`, `git`).
        #[arg(long)]
        kind: Option<String>,
        /// SPDX license identifier recorded in `manifest.toml`.
        #[arg(long, default_value = "Apache-2.0")]
        license: String,
        /// Optional monotonic revocation epoch.
        #[arg(long, default_value_t = 1)]
        crl_epoch: u64,
        /// Mark export as consuming tainted input lineage.
        #[arg(long)]
        tainted: bool,
        /// Assert verified OrgMdm override policy for opaque binary export.
        #[arg(long)]
        org_mdm_override: bool,
        /// Path to single-use JSON `AirgapExportReceipt`.
        #[arg(long)]
        receipt: Option<PathBuf>,
        /// Optional explicit bundle identifier (required when matching precomputed receipts).
        #[arg(long)]
        bundle_id: Option<String>,
        /// Optional maximum byte size per split-media slice (`1..=3.5 GiB`).
        #[arg(long)]
        max_slice_bytes: Option<u64>,
        /// Path to 4,064-byte raw `G17.5` signing key file.
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Parse `manifest.toml` (`<= 256 KiB`) and check `manifest.sig` length without copying slices.
    Inspect {
        /// Source `.srx-depot/` directory.
        #[arg(long = "in")]
        src: PathBuf,
        /// Optional path to 1,984-byte raw `G17.5` verifying key file.
        #[arg(long)]
        verifying_key: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run single-pass manifest-first import into `0700` quarantine.
    Import {
        /// Source `.srx-depot/` directory.
        #[arg(long = "in")]
        src: PathBuf,
        /// Path to 1,984-byte raw `G17.5` verifying key file.
        #[arg(long)]
        verifying_key: PathBuf,
        /// Minimum accepted revocation epoch.
        #[arg(long, default_value_t = 0)]
        min_crl_epoch: u64,
        /// Treat CRL epoch as fresh (`Fresh` vs `Stale`).
        #[arg(long, default_value_t = true)]
        crl_fresh: bool,
        /// Optional local pre-import `Cargo.lock` path for Lane A checks.
        #[arg(long)]
        local_cargo_lock: Option<PathBuf>,
        /// Optional path to newline-delimited revoked verifying-key SHA-256 fingerprints.
        #[arg(long)]
        revoked_keys: Option<PathBuf>,
        /// Override free disk quota check in bytes.
        #[arg(long, default_value_t = DEFAULT_FREE_QUOTA_BYTES)]
        quota_bytes: u64,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Promote a verified quarantine import to a destination directory.
    Promote {
        /// Quarantine import identifier.
        import_id: String,
        /// Destination directory path.
        #[arg(long)]
        to: PathBuf,
        /// Confirm explicit human approval for Lane B or Lane C promotion.
        #[arg(long)]
        human_approved: bool,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Delete a staged quarantine import and mark it `Discarded`.
    Discard {
        /// Quarantine import identifier.
        import_id: String,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Export or import optical Base45 QR `SyncFrontier` waterline frames.
    Frontier {
        #[command(subcommand)]
        cmd: FrontierCommand,
    },
}

/// Subcommands under `srx bundle frontier`.
#[derive(Debug, Subcommand)]
pub enum FrontierCommand {
    /// Encode a compact `SyncFrontier` waterline into Base45 QR frames.
    Export {
        /// Workspace identifier (`[A-Za-z0-9._-]`).
        #[arg(long)]
        workspace_id: String,
        /// Repository HEAD commit OID hex (`40` or `64` hex chars).
        #[arg(long)]
        head_oid: String,
        /// CRDT frontier BLAKE3 hex digest (`64` hex chars).
        #[arg(long)]
        crdt_digest: String,
        /// Optional path to 4,064-byte raw `G17.5` signing key file.
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Optional path to write newline-delimited QR frame strings.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Decode and verify Base45 QR `SyncFrontier` waterline frames.
    Import {
        /// QR frame string (repeatable, order-independent).
        #[arg(long = "frame")]
        frames: Vec<String>,
        /// Optional newline-delimited file containing QR frame strings.
        #[arg(long = "in")]
        input_file: Option<PathBuf>,
        /// Optional path to 1,984-byte raw `G17.5` verifying key file.
        #[arg(long)]
        verifying_key: Option<PathBuf>,
        /// Optional path to newline-delimited revoked verifying-key SHA-256 fingerprints.
        #[arg(long)]
        revoked_keys: Option<PathBuf>,
        /// Fail closed if the waterline is unsigned.
        #[arg(long)]
        require_signature: bool,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `srx depot`.
#[derive(Debug, Subcommand)]
pub enum DepotCommand {
    /// Import a `.srx-depot/` bundle and auto-promote Lane A exact local-pin entries.
    Sync {
        /// Source `.srx-depot/` directory.
        #[arg(long = "in")]
        src: PathBuf,
        /// Destination directory for Lane A auto-promoted artifacts.
        #[arg(long)]
        to: PathBuf,
        /// Path to 1,984-byte raw `G17.5` verifying key file.
        #[arg(long)]
        verifying_key: PathBuf,
        /// Minimum accepted revocation epoch.
        #[arg(long, default_value_t = 0)]
        min_crl_epoch: u64,
        /// Treat CRL epoch as fresh (`Fresh` vs `Stale`).
        #[arg(long, default_value_t = true)]
        crl_fresh: bool,
        /// Local pre-import `Cargo.lock` path for Lane A checks.
        #[arg(long)]
        local_cargo_lock: Option<PathBuf>,
        /// Optional path to newline-delimited revoked verifying-key SHA-256 fingerprints.
        #[arg(long)]
        revoked_keys: Option<PathBuf>,
        /// Override Sharbh state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Inputs collected for deterministic `srx doctor --airgap` evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AirgapDoctorInputs {
    pub active_route_or_iface: bool,
    pub can_enforce_airgap_alone: bool,
    pub advisory_mode: bool,
    pub ambient_egress_keys: Vec<String>,
    pub radio_advisory: HostRadioAdvisory,
}

/// One diagnostic finding emitted by `srx doctor --airgap`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AirgapDoctorFinding {
    pub rule_id: &'static str,
    pub level: &'static str,
    pub message: String,
}

/// Evaluated exit code and findings for `srx doctor --airgap`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AirgapDoctorVerdict {
    pub exit_code: u8,
    pub radio_advisory: HostRadioAdvisory,
    pub findings: Vec<AirgapDoctorFinding>,
}

/// Evaluates `srx doctor --airgap` with precedence `13 > 10 > 12 > 11 > 0`.
/// `--advisory` downgrades exit code `10` to SARIF `warning`.
pub fn evaluate_airgap_doctor(inputs: &AirgapDoctorInputs) -> AirgapDoctorVerdict {
    let mut findings = Vec::new();

    if inputs.active_route_or_iface {
        findings.push(AirgapDoctorFinding {
            rule_id: "SRX-AIRGAP-NET-ROUTE",
            level: "error",
            message: "Active non-loopback interface or default IPv4/IPv6 route detected."
                .to_owned(),
        });
    }
    if !inputs.can_enforce_airgap_alone {
        let level = if inputs.advisory_mode {
            "warning"
        } else {
            "error"
        };
        findings.push(AirgapDoctorFinding {
            rule_id: "SRX-AIRGAP-SANDBOX-TIER",
            level,
            message: "Host sandbox cannot enforce strict airgap alone without a microVM."
                .to_owned(),
        });
    }
    if !inputs.ambient_egress_keys.is_empty() {
        findings.push(AirgapDoctorFinding {
            rule_id: "SRX-AIRGAP-AMBIENT-EGRESS",
            level: "error",
            message: format!(
                "Ambient egress configuration keys active: {}.",
                inputs.ambient_egress_keys.join(", ")
            ),
        });
    }
    match inputs.radio_advisory {
        HostRadioAdvisory::Active => findings.push(AirgapDoctorFinding {
            rule_id: "SRX-AIRGAP-RADIO-ACTIVE",
            level: "error",
            message: "Active local RF radio detected.".to_owned(),
        }),
        HostRadioAdvisory::Partial => findings.push(AirgapDoctorFinding {
            rule_id: "SRX-AIRGAP-RADIO-PARTIAL",
            level: "note",
            message: "Platform RF radio visibility is partial on this host.".to_owned(),
        }),
        HostRadioAdvisory::Clear => {}
    }

    let exit_code = if inputs.active_route_or_iface {
        13
    } else if !inputs.can_enforce_airgap_alone && !inputs.advisory_mode {
        10
    } else if !inputs.ambient_egress_keys.is_empty() {
        12
    } else if inputs.radio_advisory == HostRadioAdvisory::Active {
        11
    } else {
        0
    };

    AirgapDoctorVerdict {
        exit_code,
        radio_advisory: inputs.radio_advisory,
        findings,
    }
}

/// Collects active ambient egress environment variable names without returning values.
pub fn collect_ambient_egress_keys() -> Vec<String> {
    let mut keys = Vec::new();
    for &key in AMBIENT_EGRESS_KEYS {
        let Ok(raw) = std::env::var(key) else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let active = match key {
            "SRX_UPDATE_CHECK" => !matches!(lower.as_str(), "0" | "false" | "off" | "no"),
            "SRX_OTLP_ENABLED" => matches!(lower.as_str(), "1" | "true" | "on" | "yes"),
            _ => true,
        };
        if active {
            keys.push(key.to_owned());
        }
    }
    keys
}

/// Executes `srx doctor --airgap` with optional `--json`, `--sarif`, and `--advisory`.
pub fn cmd_doctor_airgap(json: bool, sarif: bool, advisory: bool) -> ExitCode {
    let report = run_doctor_probes();
    let radio_advisory = match probe_host_radio_advisory() {
        HostRadioProbe::Clear => HostRadioAdvisory::Clear,
        HostRadioProbe::Active => HostRadioAdvisory::Active,
        HostRadioProbe::Partial => HostRadioAdvisory::Partial,
    };
    let verdict = evaluate_airgap_doctor(&AirgapDoctorInputs {
        active_route_or_iface: has_active_network_route_or_iface(),
        can_enforce_airgap_alone: report.can_enforce_airgap_alone,
        advisory_mode: advisory,
        ambient_egress_keys: collect_ambient_egress_keys(),
        radio_advisory,
    });

    if sarif {
        let results: Vec<serde_json::Value> = verdict
            .findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "ruleId": f.rule_id,
                    "level": f.level,
                    "message": { "text": f.message }
                })
            })
            .collect();
        let doc = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "srx", "version": env!("CARGO_PKG_VERSION") } },
                "results": results
            }]
        });
        if let Ok(rendered) = serde_json::to_string_pretty(&doc) {
            println!("{rendered}");
        }
    } else if json {
        if let Ok(rendered) = serde_json::to_string_pretty(&verdict) {
            println!("{rendered}");
        }
    } else {
        println!(
            "Sharbh Air-Gap Doctor exit_code={} radio={:?} findings={}",
            verdict.exit_code,
            verdict.radio_advisory,
            verdict.findings.len()
        );
        for f in &verdict.findings {
            println!("  [{}] {}: {}", f.level, f.rule_id, f.message);
        }
    }

    ExitCode::from(verdict.exit_code)
}

/// Fail-closed `G17.5` signer adapter backed by `srx-sandbox-sys::pqc`.
pub struct PqcCompsigSigner {
    sk: Option<Zeroizing<[u8; PQC_COMPSIG_SK_BYTES]>>,
}

impl PqcCompsigSigner {
    /// Loads a raw 4,064-byte non-zero `G17.5` signing key file via `O_NOFOLLOW | O_NONBLOCK`.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let bytes = Zeroizing::new(
            srx_sys::read_regular_file_capped(path, PQC_COMPSIG_SK_BYTES as u64, "signing key")
                .map_err(|e| format!("read signing key: {e}"))?,
        );
        if bytes.len() != PQC_COMPSIG_SK_BYTES {
            return Err(format!(
                "signing key must be exactly {PQC_COMPSIG_SK_BYTES} bytes"
            ));
        }
        let mut sk = Zeroizing::new([0u8; PQC_COMPSIG_SK_BYTES]);
        sk.copy_from_slice(&bytes);
        if sk.iter().all(|&b| b == 0) {
            return Err("signing key must not be all zeros".to_owned());
        }
        Ok(Self { sk: Some(sk) })
    }
}

impl DepotSigSigner for PqcCompsigSigner {
    fn sign_manifest(&self, manifest_bytes: &[u8]) -> Result<[u8; DEPOT_COMPSIG_BYTES], SysError> {
        let mut rand64 = Zeroizing::new([0u8; PQC_COMPSIG_SIGN_RAND_BYTES]);
        let digest = blake3::hash(manifest_bytes);
        rand64[..32].copy_from_slice(digest.as_bytes());
        getrandom::fill(&mut rand64[32..])
            .map_err(|e| SysError::Io(format!("OS CSPRNG failed for PQC signing nonce: {e}")))?;
        match self.sk.as_ref() {
            Some(sk) => compsig_sign(sk, manifest_bytes, PQC_BUNDLE_DOMAIN, &rand64)
                .map_err(|e| SysError::Unsupported(e.to_string())),
            None if is_pqc_archive_linked() => Err(SysError::Unsupported(
                "--signing-key is required when srx-pqc-sys G17.5 archive is linked".to_owned(),
            )),
            None => Err(SysError::Unsupported(
                "srx-pqc-sys G17.5 archive absent; bundle signing fails closed".to_owned(),
            )),
        }
    }
}

/// Fail-closed `G17.5` verifier adapter backed by `srx-sandbox-sys::pqc`.
pub struct PqcCompsigVerifier {
    vk: [u8; PQC_COMPSIG_VK_BYTES],
}

impl PqcCompsigVerifier {
    /// Loads a raw 1,984-byte non-zero `G17.5` verifying key file via `O_NOFOLLOW | O_NONBLOCK`.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let bytes =
            srx_sys::read_regular_file_capped(path, PQC_COMPSIG_VK_BYTES as u64, "verifying key")
                .map_err(|e| format!("read verifying key: {e}"))?;
        let vk: [u8; PQC_COMPSIG_VK_BYTES] = bytes
            .try_into()
            .map_err(|_| format!("verifying key must be exactly {PQC_COMPSIG_VK_BYTES} bytes"))?;
        if vk.iter().all(|&b| b == 0) {
            return Err("verifying key must not be all zeros".to_owned());
        }
        Ok(Self { vk })
    }

    /// Returns lowercase hex SHA-256 fingerprint of this verifying key.
    pub fn fingerprint_sha256_hex(&self) -> String {
        lower_hex(&Sha256::digest(self.vk))
    }

    /// Fails closed if this key fingerprint appears in the offline revocation list at `path`.
    pub fn ensure_not_revoked(&self, revoked_keys_path: Option<&Path>) -> Result<(), String> {
        let Some(path) = revoked_keys_path else {
            return Ok(());
        };
        let raw = srx_sys::read_regular_file_capped(
            path,
            srx_sys::DEPOT_MAX_REVOKED_KEYS_BYTES,
            "revoked keys list",
        )
        .map_err(|e| format!("read revoked keys list: {e}"))?;
        let text =
            String::from_utf8(raw).map_err(|e| format!("revoked keys list must be UTF-8: {e}"))?;
        let revoked = parse_revoked_key_fingerprints(&text).map_err(|e| e.to_string())?;
        let fp = self.fingerprint_sha256_hex();
        if revoked.contains(&fp) {
            return Err(format!(
                "verifying key fingerprint `{fp}` is revoked by offline revocation list"
            ));
        }
        Ok(())
    }
}

impl DepotSigVerifier for PqcCompsigVerifier {
    fn verify_manifest(&self, manifest_bytes: &[u8], sig_bytes: &[u8]) -> Result<(), SysError> {
        let sig: [u8; DEPOT_COMPSIG_BYTES] = sig_bytes.try_into().map_err(|_| {
            SysError::Io(format!("manifest.sig must be {DEPOT_COMPSIG_BYTES} bytes"))
        })?;
        let valid = compsig_verify(&self.vk, manifest_bytes, PQC_BUNDLE_DOMAIN, &sig)
            .map_err(|e| SysError::Unsupported(e.to_string()))?;
        if valid {
            Ok(())
        } else {
            Err(SysError::Io("invalid G17.5 manifest signature".to_owned()))
        }
    }
}

/// Scans input files via `O_NOFOLLOW` and `StreamingSecretScrubber`.
/// Never records or prints matched secret text or prefix hashes.
pub fn scan_files_for_export(files: &[PathBuf]) -> Result<ExportScanClass, String> {
    let nfs = NativeFs;
    let mut saw_opaque = false;
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES];

    for path in files {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("invalid filename: {}", path.display()))?;
        let root = ConfinedDir::open(parent).map_err(|e| e.to_string())?;
        let mut file = nfs
            .open_read_nofollow_under(&root, file_name)
            .map_err(|e| e.to_string())?;
        let mut scrubber = StreamingSecretScrubber::new();
        let mut tail_utf8: Vec<u8> = Vec::new();
        let mut file_opaque = false;

        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| format!("read `{}` failed: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            if chunk.contains(&0u8) {
                file_opaque = true;
            } else {
                let mut check = tail_utf8;
                check.extend_from_slice(chunk);
                match std::str::from_utf8(&check) {
                    Ok(_) => tail_utf8 = Vec::new(),
                    Err(err) => {
                        if let Some(bad_len) = err.error_len() {
                            let _ = bad_len;
                            file_opaque = true;
                            tail_utf8 = Vec::new();
                        } else {
                            let valid_up_to = err.valid_up_to();
                            tail_utf8 = check[valid_up_to..].to_vec();
                        }
                    }
                }
            }
            if matches!(scrubber.push_chunk(chunk), ScrubStatus::SecretFound { .. }) {
                return Ok(ExportScanClass::MatchedSecret);
            }
        }
        if !tail_utf8.is_empty() {
            file_opaque = true;
        }
        if file_opaque {
            saw_opaque = true;
        }
    }

    if saw_opaque {
        Ok(ExportScanClass::OpaqueUnscannable)
    } else {
        Ok(ExportScanClass::Clean)
    }
}

fn skip_csi_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        if ('0'..='?').contains(&c) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    while let Some(&c) = chars.peek() {
        if (' '..='/').contains(&c) {
            let _ = chars.next();
        } else {
            break;
        }
    }
    if let Some(&c) = chars.peek()
        && ('@'..='~').contains(&c)
    {
        let _ = chars.next();
    }
}

fn skip_st_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, allow_bel: bool) {
    while let Some(c) = chars.next() {
        if (allow_bel && c == '\x07') || c == '\u{009C}' {
            break;
        }
        if c == '\x1b' && chars.peek().copied() == Some('\\') {
            let _ = chars.next();
            break;
        }
    }
}

/// Strips 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF escapes, BiDi overrides, invisible format chars, variation selectors, and unsafe controls.
pub fn strip_terminal_hazards(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    skip_csi_sequence(&mut chars);
                }
                Some(']') => {
                    let _ = chars.next();
                    skip_st_sequence(&mut chars, true);
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    skip_st_sequence(&mut chars, false);
                }
                Some(' '..='/') => {
                    while let Some(&c) = chars.peek() {
                        if (' '..='/').contains(&c) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&c) = chars.peek()
                        && ('0'..='~').contains(&c)
                    {
                        let _ = chars.next();
                    }
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            skip_csi_sequence(&mut chars);
            continue;
        }
        if ch == '\u{009D}' {
            skip_st_sequence(&mut chars, true);
            continue;
        }
        if matches!(ch, '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}') {
            skip_st_sequence(&mut chars, false);
            continue;
        }
        if srx_proto::is_invisible_format(ch)
            || matches!(ch, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
        {
            continue;
        }
        if ch.is_control() && ch != '\n' && ch != '\t' {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Parses 64-hex SHA-256 checksums strictly from a local pre-import `Cargo.lock`.
pub fn parse_local_cargo_lock_checksums(path: &Path) -> Result<BTreeSet<String>, String> {
    let raw = srx_sys::read_regular_file_capped(path, MAX_CARGO_LOCK_BYTES, "local Cargo.lock")
        .map_err(|e| format!("read local Cargo.lock: {e}"))?;
    let text =
        String::from_utf8(raw).map_err(|e| format!("local Cargo.lock must be UTF-8: {e}"))?;
    let mut set = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("checksum = \"")
            && let Some(hex) = rest.strip_suffix('"')
            && hex.len() == 64
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && hex.bytes().any(|b| b != b'0')
        {
            set.insert(hex.to_ascii_lowercase());
        }
    }
    Ok(set)
}

fn is_onnx_external_data_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".onnx.data") || lower.ends_with(".onnx_data") || lower.contains(".onnx.data.")
}

/// Classifies an imported manifest into Lane A, Lane B, or Lane C after checking SPDX allowlist.
pub fn classify_import_lane(
    manifest: &DepotManifest,
    local_lock_checksums: &BTreeSet<String>,
    local_model_pins: &BTreeSet<String>,
    crl_fresh: bool,
) -> Result<QuarantineLane, String> {
    let mut slice_sha_map = std::collections::BTreeMap::new();
    for s in &manifest.slices {
        slice_sha_map.insert(s.name.as_str(), s.sha256_hex.to_ascii_lowercase());
    }

    let mut all_lane_a = crl_fresh && !manifest.entries.is_empty();
    let mut all_lane_b = !manifest.entries.is_empty();

    for entry in &manifest.entries {
        let artifact_class = if entry.kind == "model" {
            HubArtifactClass::ModelWeight
        } else {
            HubArtifactClass::Skill
        };
        if !is_allowed_hub_spdx(&entry.license_spdx, artifact_class) {
            return Err(format!(
                "disallowed SPDX license `{}` for entry `{}`",
                entry.license_spdx, entry.path
            ));
        }

        let Some(slice_sha) = slice_sha_map.get(entry.slice_ref.as_str()) else {
            return Err(format!(
                "entry `{}` references missing slice `{}`",
                entry.path, entry.slice_ref
            ));
        };
        for extra in &entry.extra_slices {
            if !slice_sha_map.contains_key(extra.as_str()) {
                return Err(format!(
                    "entry `{}` references missing extra slice `{extra}`",
                    entry.path
                ));
            }
        }

        // Never auto-promote multi-slice entries via single-slice pin hashes.
        let entry_pinned = if !entry.extra_slices.is_empty() {
            false
        } else {
            match entry.kind.as_str() {
                "crate" => local_lock_checksums.contains(slice_sha),
                "model" => {
                    !is_onnx_external_data_path(&entry.path) && local_model_pins.contains(slice_sha)
                }
                "shulni" => local_model_pins.contains(slice_sha),
                _ => false,
            }
        };
        if !entry_pinned {
            all_lane_a = false;
        }
        if !matches!(
            entry.kind.as_str(),
            "text" | "diff" | "loro" | "plan" | "sn"
        ) {
            all_lane_b = false;
        }
    }

    if all_lane_a {
        Ok(QuarantineLane::AutoPinned)
    } else if all_lane_b {
        Ok(QuarantineLane::HumanReview)
    } else {
        Ok(QuarantineLane::Hardened)
    }
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1)
}

const MAX_AIRGAP_PATH_BYTES: usize = 4_096;

fn is_invisible_or_control(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_frontier_cli_path(path: &Path, reject_parent_dir: bool) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err("frontier path must not be empty".to_owned());
    }
    if raw.trim_start().starts_with('-') {
        return Err("frontier path must not start with '-'".to_owned());
    }
    if raw.len() > MAX_AIRGAP_PATH_BYTES {
        return Err(format!(
            "frontier path exceeds maximum length ({MAX_AIRGAP_PATH_BYTES} bytes)"
        ));
    }
    if raw
        .chars()
        .any(|c| is_invisible_or_control(c) || crate::audit::is_unsafe_path_char(c))
    {
        return Err("frontier path contains control or invisible characters".to_owned());
    }
    if path.components().any(|c| match c {
        Component::ParentDir => reject_parent_dir,
        Component::Normal(seg) => seg.to_str().is_some_and(is_windows_reserved_stem),
        _ => false,
    }) {
        return Err("frontier path contains traversal or reserved device name".to_owned());
    }
    Ok(())
}

fn validate_clean_path(path: &Path, label: &str) -> Result<(), String> {
    let lossy = path.to_string_lossy();
    if path.as_os_str().is_empty() || lossy.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if lossy.trim_start().starts_with('-') {
        return Err(format!("{label} must not start with '-'"));
    }
    if lossy.len() > MAX_AIRGAP_PATH_BYTES {
        return Err(format!(
            "{label} exceeds maximum path length ({MAX_AIRGAP_PATH_BYTES} bytes)"
        ));
    }
    if lossy.chars().any(is_invisible_or_control) {
        return Err(format!("{label} contains control or invisible characters"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{label} must not contain parent traversal"));
    }
    if path.components().any(|c| {
        matches!(
            c,
            Component::Normal(seg) if seg.to_str().is_some_and(is_windows_reserved_stem)
        )
    }) {
        return Err(format!("{label} uses a Windows reserved device name"));
    }
    Ok(())
}

fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && !id.starts_with('-')
        && !id.ends_with('.')
        && !id.contains(':')
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains("..")
        && !is_windows_reserved_stem(id)
        && !id
            .chars()
            .any(|c| is_invisible_or_control(c) || c.is_whitespace())
}

fn is_safe_dest_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.eq_ignore_ascii_case(".git")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains(':')
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && !name.ends_with('.')
        && !is_windows_reserved_stem(name)
        && !name.chars().any(is_invisible_or_control)
}

fn ensure_regular_dir(path: &Path, mode_0700: bool, label: &str) -> Result<bool, String> {
    validate_clean_path(path, label)?;
    let created = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "{label} is not a regular directory: {}",
                    path.display()
                ));
            }
            false
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            if mode_0700 {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(path)
                .map_err(|err| format!("create {label}: {err}"))?;
            let meta = fs::symlink_metadata(path).map_err(|err| format!("stat {label}: {err}"))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "{label} is not a regular directory: {}",
                    path.display()
                ));
            }
            true
        }
        Err(e) => return Err(format!("stat {label}: {e}")),
    };
    #[cfg(unix)]
    if mode_0700 {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {label}: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = mode_0700;
    Ok(created)
}

fn stream_verify_slice_into(
    q_root: &ConfinedDir,
    slice: &srx_sys::DepotSlice,
    buf: &mut [u8],
    mut on_chunk: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let nfs = NativeFs;
    let rel = format!("slices/{}", slice.name);
    let mut reader = nfs
        .open_read_nofollow_under(q_root, &rel)
        .map_err(|e| format!("open quarantine slice `{}`: {e}", slice.name))?;
    let mut blake = blake3::Hasher::new();
    let mut sha = Sha256::new();
    let mut seen = 0u64;
    loop {
        let n = reader
            .read(buf)
            .map_err(|e| format!("read quarantine slice `{}`: {e}", slice.name))?;
        if n == 0 {
            break;
        }
        seen = seen
            .checked_add(n as u64)
            .ok_or_else(|| format!("slice `{}` length overflow", slice.name))?;
        if seen > slice.byte_len || seen > srx_sys::DEPOT_MAX_SLICE_BYTES {
            return Err(format!(
                "quarantine slice `{}` exceeded declared length",
                slice.name
            ));
        }
        let chunk = &buf[..n];
        blake.update(chunk);
        sha.update(chunk);
        on_chunk(chunk)?;
    }
    if seen != slice.byte_len {
        return Err(format!(
            "quarantine slice `{}` truncated: expected {} bytes, got {seen}",
            slice.name, slice.byte_len
        ));
    }
    let got_b3 = blake.finalize().to_hex().to_string();
    let got_sha = lower_hex(&sha.finalize());
    if got_b3 != slice.blake3_hex.to_ascii_lowercase()
        || got_sha != slice.sha256_hex.to_ascii_lowercase()
    {
        return Err(format!("quarantine slice `{}` digest mismatch", slice.name));
    }
    Ok(())
}

fn open_kernel_store(state_dir: &Path) -> Result<KernelStore, String> {
    let _ = ensure_regular_dir(state_dir, true, "state_dir")?;
    let db_path = state_dir.join(KERNEL_DB_FILE);
    if let Ok(meta) = fs::symlink_metadata(&db_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "kernel db path is not a regular file: {}",
            db_path.display()
        ));
    }
    KernelStore::open(&db_path).map_err(|e| format!("open kernel db: {e}"))
}

fn base_policy_ctx(
    egress_tier: EgressTier,
    tainted: bool,
    human_approved: bool,
    scrubbed_clean: bool,
) -> PolicyContext {
    PolicyContext {
        session_id: SessionId([0u8; 16]),
        autonomy_mode: AutonomyMode::PairXp,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier,
        agent_mode: AgentMode::Build,
        tainted_by_untrusted_read: tainted,
        action_consumes_tainted_input: tainted,
        target_is_pinned_llm_provider: false,
        source_trust_rank: TrustRank::VerifiedArtifact,
        action_risk: ActionRisk::ExternalMutation,
        human_approved,
        hardware_biometric_verified: false,
        voice_confirmed: false,
        has_verified_tier3_override: false,
        pinned_allowlist_match: false,
        room_shared: false,
        scrubbed_clean,
        surface_kind: SurfaceKind::Cli,
        peer_role: "operator".to_owned(),
        peer_verified: true,
        peer_revoked: false,
        target_url_scheme: None,
        target_url_host: None,
        target_url_path: None,
        expected_source_digest: None,
        declassification: None,
    }
}

fn build_scoped_declass_receipt(
    sk: &SigningKey,
    digest: ContentDigest,
    scope: &str,
    now: i64,
) -> DeclassificationReceipt {
    let mut receipt = DeclassificationReceipt {
        receipt_id: *Uuid::now_v7().as_bytes(),
        source_digest: digest,
        destination_scope: scope.to_owned(),
        action_risk: ActionRisk::ExternalMutation,
        approved_by: "airgap-export-receipt".to_owned(),
        expires_ns: now.saturating_add(60_000_000_000),
        signature: [0u8; 64],
    };
    let mut hasher = Sha256::new();
    hasher.update(b"srx.declass.v1");
    hasher.update(receipt.receipt_id);
    hasher.update(receipt.source_digest.0);
    hasher.update((receipt.destination_scope.len() as u64).to_le_bytes());
    hasher.update(receipt.destination_scope.as_bytes());
    hasher.update([receipt.action_risk as u8]);
    hasher.update((receipt.approved_by.len() as u64).to_le_bytes());
    hasher.update(receipt.approved_by.as_bytes());
    hasher.update(receipt.expires_ns.to_le_bytes());
    receipt.signature = sk.sign(&hasher.finalize()).to_bytes();
    receipt
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Export options passed to [`run_bundle_export_with_signer`].
pub struct ExportRequest<'a> {
    pub inputs: &'a [PathBuf],
    pub kind: &'a str,
    pub license_spdx: &'a str,
    pub out_dir: &'a Path,
    pub state_dir: &'a Path,
    pub crl_epoch: u64,
    pub tainted: bool,
    pub org_mdm_override: bool,
    pub receipt_path: Option<&'a Path>,
    pub bundle_id: Option<&'a str>,
    pub max_slice_bytes: Option<u64>,
    pub now_ns: i64,
}

/// Result returned by [`run_bundle_export_with_signer`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ExportReport {
    pub bundle_id: String,
    pub scan_class: String,
    pub manifest_commitment_xof48: String,
    pub slices: usize,
    pub receipt_consumed: bool,
}

/// Runs secret scan, Cedar `inv-13a`/`inv-13b` gate, local seal, media copy, and receipt commit.
/// On media copy failure, the single-use receipt is NOT committed to `consumed_receipts`.
pub fn run_bundle_export_with_signer(
    req: &ExportRequest<'_>,
    signer: &dyn DepotSigSigner,
) -> Result<ExportReport, String> {
    if req.inputs.is_empty() || req.inputs.len() > srx_sys::DEPOT_MAX_ENTRIES {
        return Err(format!(
            "input count {} outside 1..={}",
            req.inputs.len(),
            srx_sys::DEPOT_MAX_ENTRIES
        ));
    }
    validate_clean_path(req.out_dir, "out_dir")?;
    let scan_class = scan_files_for_export(req.inputs)?;
    let store = open_kernel_store(req.state_dir)?;

    let receipt = if let Some(rpath) = req.receipt_path {
        let raw_bytes =
            srx_sys::read_regular_file_capped(rpath, MAX_RECEIPT_BYTES, "export receipt")
                .map_err(|e| format!("read receipt: {e}"))?;
        let raw = String::from_utf8(raw_bytes)
            .map_err(|e| format!("export receipt must be UTF-8: {e}"))?;
        let parsed: AirgapExportReceipt =
            serde_json::from_str(&raw).map_err(|e| format!("invalid receipt JSON: {e}"))?;
        if !is_safe_id(&parsed.receipt_id) {
            return Err("export receipt_id must be 1..=128 clean non-traversal bytes".to_owned());
        }
        if parsed.issuer_key_id.is_empty()
            || parsed.issuer_key_id.len() > 128
            || parsed.issuer_key_id.chars().any(is_invisible_or_control)
        {
            return Err("export receipt issuer_key_id is invalid".to_owned());
        }
        if !parsed.manifest_commitment_xof48.iter().any(|&b| b != 0) {
            return Err(
                "export receipt manifest_commitment_xof48 must not be all zeros".to_owned(),
            );
        }
        if !parsed.validate_timing(req.now_ns) {
            return Err("export receipt timing invalid or expired".to_owned());
        }
        if store
            .is_export_receipt_consumed(&parsed.receipt_id)
            .map_err(|e| e.to_string())?
        {
            return Err(format!(
                "export receipt `{}` already consumed",
                parsed.receipt_id
            ));
        }
        Some(parsed)
    } else {
        None
    };

    let bundle_id = match (req.bundle_id, receipt.as_ref()) {
        (Some(id), _) => id.to_owned(),
        (None, Some(r)) => r.receipt_id.clone(),
        (None, None) => Uuid::now_v7().to_string(),
    };
    if !is_safe_id(&bundle_id) {
        return Err("bundle_id must be 1..=128 clean non-traversal bytes".to_owned());
    }
    let (export_created_ns, export_ttl_ns) = match receipt.as_ref() {
        Some(r) => (r.created_unix_ns, r.export_ttl_ns),
        None => (req.now_ns, DEFAULT_EXPORT_TTL_NS),
    };
    let effective_org_mdm =
        req.org_mdm_override && receipt.as_ref().is_some_and(|r| r.org_mdm_authorized);
    let receipt_sk = SigningKey::from_bytes(&[0x51u8; 32]);
    let policy =
        CedarPolicyEngine::new(receipt_sk.verifying_key().to_bytes()).map_err(|e| e.to_string())?;
    let mut ctx = base_policy_ctx(
        EgressTier::AirgapLocal,
        req.tainted,
        receipt.is_some(),
        scan_class == ExportScanClass::Clean,
    );
    if let Some(ref r) = receipt {
        let digest = ContentDigest(Sha256::digest(r.manifest_commitment_xof48).into());
        ctx.expected_source_digest = Some(digest);
        ctx.declassification = Some(build_scoped_declass_receipt(
            &receipt_sk,
            digest,
            &bundle_id,
            req.now_ns,
        ));
    }

    let decision = policy
        .evaluate_with_airgap_attrs(
            &PolicyRequest {
                principal_type: "User".to_owned(),
                principal_id: "operator".to_owned(),
                action: "BundleExport".to_owned(),
                resource_type: "Repo".to_owned(),
                resource_id: bundle_id.clone(),
                context: ctx,
            },
            AirgapEvalAttrs {
                export_scan_class: scan_class,
                lane_a_pinned_match: false,
                org_mdm_override: effective_org_mdm,
                ..AirgapEvalAttrs::default()
            },
            req.now_ns,
        )
        .map_err(|e| e.to_string())?;
    if !matches!(decision.verdict, PolicyVerdict::Permit) {
        return Err(format!(
            "bundle export denied by policy: {:?}",
            decision.verdict
        ));
    }

    let staging_root = req.state_dir.join("depot-staging");
    let _ = ensure_regular_dir(&staging_root, true, "depot-staging")?;
    let staging_dir = staging_root.join(&bundle_id);
    let mut specs = Vec::with_capacity(req.inputs.len());
    for input in req.inputs {
        let logical = input
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "input path must have valid UTF-8 filename".to_owned())?;
        specs.push(DepotInputSpec {
            source_path: input.as_path(),
            kind: req.kind,
            logical_path: logical,
            license_spdx: req.license_spdx,
        });
    }
    let receipt_id_ref = receipt.as_ref().map(|r| r.receipt_id.as_str());
    let slice_cap = req
        .max_slice_bytes
        .unwrap_or(srx_sys::DEPOT_MAX_SLICE_BYTES);
    let (manifest, _sig) = export_depot_local_with_slice_cap(
        &specs,
        &staging_dir,
        &bundle_id,
        scan_class.as_cedar_str(),
        req.crl_epoch,
        export_created_ns,
        export_ttl_ns,
        receipt_id_ref,
        slice_cap,
        signer,
    )
    .map_err(|e| e.to_string())?;

    if let Some(ref r) = receipt
        && lower_hex(&r.manifest_commitment_xof48) != manifest.manifest_commitment_xof48
    {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err("receipt manifest_commitment_xof48 does not match sealed bundle".to_owned());
    }

    if let Err(err) = copy_depot_dir(&staging_dir, req.out_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(format!("copy sealed bundle to media failed: {err}"));
    }

    let receipt_consumed = if let Some(ref r) = receipt {
        store
            .consume_export_receipt(&ConsumedReceiptRecord {
                receipt_id: r.receipt_id.clone(),
                manifest_commitment_hex: manifest.manifest_commitment_xof48.clone(),
                issuer_key_id: r.issuer_key_id.clone(),
                consumed_unix_ns: req.now_ns,
            })
            .map_err(|e| e.to_string())?;
        true
    } else {
        false
    };

    let _ = fs::remove_dir_all(&staging_dir);
    Ok(ExportReport {
        bundle_id,
        scan_class: scan_class.as_cedar_str().to_owned(),
        manifest_commitment_xof48: manifest.manifest_commitment_xof48,
        slices: manifest.slices.len(),
        receipt_consumed,
    })
}

/// Summary returned by `srx bundle inspect`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InspectReport {
    pub bundle_id: String,
    pub format_version: u32,
    pub export_scan_class: String,
    pub crl_epoch: u64,
    pub slices: usize,
    pub entries: usize,
    pub sig_bytes: usize,
    pub sig_verified: bool,
}

/// Parses `manifest.toml` (`<= 256 KiB`) and checks `manifest.sig` without copying slices.
pub fn run_bundle_inspect(
    src_dir: &Path,
    verifier: Option<&dyn DepotSigVerifier>,
    now_ns: i64,
) -> Result<InspectReport, String> {
    let root = ConfinedDir::open(src_dir).map_err(|e| e.to_string())?;
    let (manifest_raw, manifest) = parse_manifest_capped(&root).map_err(|e| e.to_string())?;
    let _ = manifest.validate(now_ns).map_err(|e| e.to_string())?;
    let nfs = NativeFs;
    let sig_raw = srx_sys::OsFs::read_capped_under(
        &nfs,
        &root,
        DEPOT_SIG_FILE,
        (DEPOT_COMPSIG_BYTES + 1) as u64,
    )
    .map_err(|e| e.to_string())?;
    if sig_raw.len() != DEPOT_COMPSIG_BYTES {
        return Err(format!(
            "{DEPOT_SIG_FILE} must be exactly {DEPOT_COMPSIG_BYTES} bytes, got {}",
            sig_raw.len()
        ));
    }
    let sig_verified = if let Some(v) = verifier {
        v.verify_manifest(&manifest_raw, &sig_raw)
            .map_err(|e| e.to_string())?;
        true
    } else {
        false
    };
    Ok(InspectReport {
        bundle_id: manifest.bundle_id,
        format_version: manifest.format_version,
        export_scan_class: manifest.export_scan_class,
        crl_epoch: manifest.crl_epoch,
        slices: manifest.slices.len(),
        entries: manifest.entries.len(),
        sig_bytes: sig_raw.len(),
        sig_verified,
    })
}

/// Result returned by [`run_bundle_import_with_verifier`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportReport {
    pub import_id: String,
    pub bundle_id: String,
    pub lane: u8,
    pub total_bytes: u64,
    pub state: String,
}

/// Runs single-pass manifest-first import into `0700` quarantine and records it in `srx-kernel.db`.
#[allow(clippy::too_many_arguments)]
pub fn run_bundle_import_with_verifier(
    src_dir: &Path,
    state_dir: &Path,
    verifier: &dyn DepotSigVerifier,
    min_crl_epoch: u64,
    crl_fresh: bool,
    local_cargo_lock: Option<&Path>,
    local_model_pins: &BTreeSet<String>,
    quota_bytes: u64,
    now_ns: i64,
) -> Result<ImportReport, String> {
    let lock_pins = match local_cargo_lock {
        Some(p) => parse_local_cargo_lock_checksums(p)?,
        None => BTreeSet::new(),
    };
    let store = open_kernel_store(state_dir)?;
    let quarantine_root = state_dir.join("quarantine");
    let _ = ensure_regular_dir(&quarantine_root, true, "quarantine")?;
    let import_id = Uuid::now_v7().to_string();
    let quarantine_dir = quarantine_root.join(&import_id);

    let report = import_depot_manifest_first(
        src_dir,
        &quarantine_dir,
        verifier,
        min_crl_epoch,
        quota_bytes,
        now_ns,
    )
    .map_err(|e| e.to_string())?;

    let lane = (|| -> Result<QuarantineLane, String> {
        let q_root = ConfinedDir::open(&quarantine_dir).map_err(|e| e.to_string())?;
        let (_raw, manifest) = parse_manifest_capped(&q_root).map_err(|e| e.to_string())?;
        classify_import_lane(&manifest, &lock_pins, local_model_pins, crl_fresh)
    })();
    let lane = match lane {
        Ok(l) => l,
        Err(err) => {
            let _ = fs::remove_dir_all(&quarantine_dir);
            return Err(err);
        }
    };

    if let Err(err) = store.upsert_quarantine_import(&QuarantineImportRecord {
        import_id: import_id.clone(),
        bundle_id: report.bundle_id.clone(),
        lane: lane as u8,
        state: "Verified".to_owned(),
        crl_epoch: report.crl_epoch,
        byte_size: report.total_bytes,
        created_unix_ns: now_ns,
        updated_unix_ns: now_ns,
    }) {
        let _ = fs::remove_dir_all(&quarantine_dir);
        return Err(err.to_string());
    }

    Ok(ImportReport {
        import_id,
        bundle_id: report.bundle_id,
        lane: lane as u8,
        total_bytes: report.total_bytes,
        state: "Verified".to_owned(),
    })
}

/// Promotes a verified quarantine import to `dst_dir` after enforcing Cedar `inv-13c`.
pub fn run_bundle_promote(
    import_id: &str,
    dst_dir: &Path,
    state_dir: &Path,
    human_approved: bool,
    now_ns: i64,
) -> Result<(), String> {
    if !is_safe_id(import_id) {
        return Err("import_id must be 1..=128 clean non-traversal bytes".to_owned());
    }
    validate_clean_path(dst_dir, "dst_dir")?;
    let dst_existed = match fs::symlink_metadata(dst_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "dst_dir is not a regular directory: {}",
                    dst_dir.display()
                ));
            }
            true
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(format!("stat dst_dir: {e}")),
    };

    let store = open_kernel_store(state_dir)?;
    let rec = store
        .get_quarantine_import(import_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("unknown quarantine import `{import_id}`"))?;
    if rec.state != "Verified" {
        return Err(format!(
            "cannot promote import `{import_id}` in state `{}`",
            rec.state
        ));
    }

    let lane_a = rec.lane == QuarantineLane::AutoPinned as u8;
    let principal_type = if human_approved { "User" } else { "Agent" };
    let policy = CedarPolicyEngine::new([0u8; 32]).map_err(|e| e.to_string())?;
    let decision = policy
        .evaluate_with_airgap_attrs(
            &PolicyRequest {
                principal_type: principal_type.to_owned(),
                principal_id: "operator".to_owned(),
                action: "BundlePromote".to_owned(),
                resource_type: "Repo".to_owned(),
                resource_id: import_id.to_owned(),
                context: base_policy_ctx(EgressTier::AirgapLocal, false, human_approved, true),
            },
            AirgapEvalAttrs {
                export_scan_class: ExportScanClass::Clean,
                lane_a_pinned_match: lane_a,
                org_mdm_override: false,
                ..AirgapEvalAttrs::default()
            },
            now_ns,
        )
        .map_err(|e| e.to_string())?;
    if !matches!(decision.verdict, PolicyVerdict::Permit) {
        return Err(format!(
            "bundle promote denied by policy: {:?}",
            decision.verdict
        ));
    }

    let q_dir = state_dir.join("quarantine").join(import_id);
    let q_root = ConfinedDir::open(&q_dir).map_err(|e| e.to_string())?;
    let q_slices = q_dir.join("slices");
    let q_slices_meta =
        fs::symlink_metadata(&q_slices).map_err(|e| format!("stat quarantine slices: {e}"))?;
    if q_slices_meta.file_type().is_symlink() || !q_slices_meta.file_type().is_dir() {
        return Err("quarantine slices dir is not a regular directory".to_owned());
    }

    let (_raw, manifest) = parse_manifest_capped(&q_root).map_err(|e| e.to_string())?;
    if manifest.bundle_id != rec.bundle_id {
        return Err("quarantine manifest bundle_id does not match ledger record".to_owned());
    }
    if manifest.entries.is_empty() {
        return Err("quarantine manifest contains no promotable entries".to_owned());
    }

    let mut slice_map: BTreeMap<&str, &srx_sys::DepotSlice> = BTreeMap::new();
    for s in &manifest.slices {
        if slice_map.insert(s.name.as_str(), s).is_some() {
            return Err(format!(
                "duplicate slice `{}` in quarantine manifest",
                s.name
            ));
        }
    }

    let mut plan: Vec<(String, Vec<&srx_sys::DepotSlice>)> =
        Vec::with_capacity(manifest.entries.len());
    let mut seen_dest_lower = BTreeSet::new();
    for entry in &manifest.entries {
        let safe_name = Path::new(&entry.path)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| is_safe_dest_filename(s))
            .ok_or_else(|| format!("unsafe entry destination `{}`", entry.path))?;
        if !seen_dest_lower.insert(safe_name.to_ascii_lowercase()) {
            return Err(format!(
                "duplicate or case-colliding destination filename `{safe_name}`"
            ));
        }
        if dst_existed {
            let dst_file = dst_dir.join(safe_name);
            match fs::symlink_metadata(&dst_file) {
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(format!(
                        "destination file already exists: {}",
                        dst_file.display()
                    ));
                }
                Err(e) => return Err(format!("stat destination `{safe_name}`: {e}")),
            }
        }
        let mut entry_seen_slices = BTreeSet::new();
        let mut entry_slices = Vec::with_capacity(1 + entry.extra_slices.len());
        let mut entry_bytes = 0u64;
        for sname in std::iter::once(entry.slice_ref.as_str())
            .chain(entry.extra_slices.iter().map(String::as_str))
        {
            if !entry_seen_slices.insert(sname) {
                return Err(format!(
                    "entry `{}` references duplicate slice `{sname}`",
                    entry.path
                ));
            }
            let slice = slice_map.get(sname).copied().ok_or_else(|| {
                format!("entry `{}` references unknown slice `{sname}`", entry.path)
            })?;
            entry_bytes = entry_bytes
                .checked_add(slice.byte_len)
                .ok_or_else(|| format!("entry `{}` byte length overflow", entry.path))?;
            entry_slices.push(slice);
        }
        if rec.lane == QuarantineLane::HumanReview as u8 && entry_bytes > MAX_HUMAN_REVIEW_BYTES {
            return Err(format!(
                "Lane B entry `{}` exceeds {MAX_HUMAN_REVIEW_BYTES} bytes",
                entry.path
            ));
        }
        plan.push((safe_name.to_owned(), entry_slices));
    }

    let created_dst_dir = ensure_regular_dir(dst_dir, false, "dst_dir")?;
    let mut created_files: Vec<PathBuf> = Vec::new();
    let promote_res = (|| -> Result<(), String> {
        let mut buf = vec![0u8; srx_sys::DEPOT_STREAM_BUF_BYTES];
        for (safe_name, entry_slices) in &plan {
            let dst_file_path = dst_dir.join(safe_name);
            if rec.lane == QuarantineLane::HumanReview as u8 {
                let cap: u64 = entry_slices
                    .iter()
                    .try_fold(0u64, |acc, s| acc.checked_add(s.byte_len))
                    .ok_or_else(|| format!("entry `{safe_name}` byte length overflow"))?;
                let mut combined = Vec::with_capacity(
                    usize::try_from(cap)
                        .map_err(|_| format!("entry `{safe_name}` exceeds addressable memory"))?,
                );
                for slice in entry_slices {
                    stream_verify_slice_into(&q_root, slice, &mut buf, |chunk| {
                        let next_len = (combined.len() as u64)
                            .checked_add(chunk.len() as u64)
                            .ok_or_else(|| format!("entry `{safe_name}` length overflow"))?;
                        if next_len > MAX_HUMAN_REVIEW_BYTES {
                            return Err(format!(
                                "Lane B entry `{safe_name}` exceeds {MAX_HUMAN_REVIEW_BYTES} bytes"
                            ));
                        }
                        combined.extend_from_slice(chunk);
                        Ok(())
                    })?;
                }
                let mut out_file = srx_sys::open_new_private_file(&dst_file_path, safe_name)
                    .map_err(|e| format!("create promoted file `{safe_name}`: {e}"))?;
                created_files.push(dst_file_path);
                let out_bytes = if let Ok(text) = std::str::from_utf8(&combined) {
                    strip_terminal_hazards(text).into_bytes()
                } else {
                    combined
                };
                out_file
                    .write_all(&out_bytes)
                    .and_then(|()| out_file.sync_all())
                    .map_err(|e| format!("write promoted file `{safe_name}`: {e}"))?;
            } else {
                let mut out_file = srx_sys::open_new_private_file(&dst_file_path, safe_name)
                    .map_err(|e| format!("create promoted file `{safe_name}`: {e}"))?;
                created_files.push(dst_file_path);
                for slice in entry_slices {
                    stream_verify_slice_into(&q_root, slice, &mut buf, |chunk| {
                        out_file
                            .write_all(chunk)
                            .map_err(|e| format!("write promoted file `{safe_name}`: {e}"))
                    })?;
                }
                out_file
                    .sync_all()
                    .map_err(|e| format!("sync promoted file `{safe_name}`: {e}"))?;
            }
        }
        Ok(())
    })();

    if let Err(err) = promote_res {
        for path in created_files {
            let _ = fs::remove_file(&path);
        }
        if created_dst_dir {
            let _ = fs::remove_dir(dst_dir);
        }
        return Err(err);
    }

    store
        .upsert_quarantine_import(&QuarantineImportRecord {
            state: "Promoted".to_owned(),
            updated_unix_ns: now_ns,
            ..rec
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Removes a staged quarantine import directory and marks the ledger row `Discarded`.
pub fn run_bundle_discard(import_id: &str, state_dir: &Path, now_ns: i64) -> Result<(), String> {
    if !is_safe_id(import_id) {
        return Err("import_id must be 1..=128 clean non-traversal bytes".to_owned());
    }
    let store = open_kernel_store(state_dir)?;
    let rec = store
        .get_quarantine_import(import_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("unknown quarantine import `{import_id}`"))?;
    let q_dir = state_dir.join("quarantine").join(import_id);
    match fs::symlink_metadata(&q_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "quarantine dir is not a regular directory: {}",
                    q_dir.display()
                ));
            }
            fs::remove_dir_all(&q_dir).map_err(|e| format!("remove quarantine dir: {e}"))?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat quarantine dir: {e}")),
    }
    store
        .upsert_quarantine_import(&QuarantineImportRecord {
            state: "Discarded".to_owned(),
            updated_unix_ns: now_ns,
            ..rec
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Imports a `.srx-depot/` bundle and auto-promotes only Lane A exact local-pin imports.
#[allow(clippy::too_many_arguments)]
pub fn run_depot_sync_with_verifier(
    src_dir: &Path,
    dst_dir: &Path,
    state_dir: &Path,
    verifier: &dyn DepotSigVerifier,
    min_crl_epoch: u64,
    crl_fresh: bool,
    local_cargo_lock: Option<&Path>,
    local_model_pins: &BTreeSet<String>,
    now_ns: i64,
) -> Result<ImportReport, String> {
    let mut imported = run_bundle_import_with_verifier(
        src_dir,
        state_dir,
        verifier,
        min_crl_epoch,
        crl_fresh,
        local_cargo_lock,
        local_model_pins,
        DEFAULT_FREE_QUOTA_BYTES,
        now_ns,
    )?;
    if imported.lane == QuarantineLane::AutoPinned as u8 {
        run_bundle_promote(&imported.import_id, dst_dir, state_dir, false, now_ns)?;
        imported.state = "Promoted".to_owned();
    }
    Ok(imported)
}

fn print_output<T: serde::Serialize>(val: &T, json: bool, text: String) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(val) {
            Ok(rendered) => {
                println!("{rendered}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: failed to serialize JSON: {e}");
                ExitCode::FAILURE
            }
        }
    } else {
        println!("{text}");
        ExitCode::SUCCESS
    }
}

/// Validates an offline `--change` identifier against option injection and path traversal.
pub fn validate_change_id(change_id: &str) -> Result<(), String> {
    if change_id.is_empty() || change_id.len() > 64 {
        return Err("change id length must be within 1..=64 ASCII bytes".to_owned());
    }
    if change_id.starts_with('-') {
        return Err("change id must not start with '-'".to_owned());
    }
    if change_id.contains("..") {
        return Err("change id must not contain '..'".to_owned());
    }
    if !change_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("change id must contain only ASCII [A-Za-z0-9._-]".to_owned());
    }
    Ok(())
}

struct StagingCleanupGuard(PathBuf);

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hardened_git_cmd(repo_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(repo_dir)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "protocol.allow=never",
            "-c",
            "core.fsmonitor=false",
        ]);
    cmd
}

fn stage_change_export(
    change_id: &str,
    repo_dir: &Path,
    kind: &str,
    state_dir: &Path,
) -> Result<(PathBuf, StagingCleanupGuard), String> {
    validate_change_id(change_id)?;
    validate_clean_path(repo_dir, "repo")?;
    let repo_meta = fs::symlink_metadata(repo_dir)
        .map_err(|e| format!("stat repo `{}`: {e}", repo_dir.display()))?;
    if repo_meta.file_type().is_symlink() || !repo_meta.file_type().is_dir() {
        return Err(format!(
            "repo is not a regular directory: {}",
            repo_dir.display()
        ));
    }

    let staging_parent = state_dir.join("staging");
    let _ = ensure_regular_dir(&staging_parent, true, "staging")?;
    let staging_dir = staging_parent.join(format!(
        "change-{}-{}",
        std::process::id(),
        Uuid::now_v7().simple()
    ));
    let _ = ensure_regular_dir(&staging_dir, true, "change staging dir")?;
    let guard = StagingCleanupGuard(staging_dir.clone());

    let staged_file = if kind == "git" {
        let file_name = format!("change-{change_id}.bundle");
        let path = staging_dir.join(&file_name);
        let output = hardened_git_cmd(repo_dir)
            .args(["bundle", "create"])
            .arg(&path)
            .arg(change_id)
            .output()
            .map_err(|e| format!("run hardened git bundle create: {e}"))?;
        if !output.status.success() {
            let err = strip_terminal_hazards(&String::from_utf8_lossy(&output.stderr));
            return Err(format!(
                "git bundle create failed for `{change_id}`: {}",
                err.trim()
            ));
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("stat staged bundle `{file_name}`: {e}"))?;
        if !meta.file_type().is_file() || meta.len() == 0 {
            return Err(format!("git bundle create produced empty `{file_name}`"));
        }
        path
    } else {
        let file_name = format!("change-{change_id}.patch");
        let path = staging_dir.join(&file_name);
        let output = hardened_git_cmd(repo_dir)
            .args(["show", "--binary", "--patch", change_id, "--"])
            .output()
            .map_err(|e| format!("run hardened git show: {e}"))?;
        if !output.status.success() {
            let err = strip_terminal_hazards(&String::from_utf8_lossy(&output.stderr));
            return Err(format!("git show failed for `{change_id}`: {}", err.trim()));
        }
        if output.stdout.is_empty() {
            return Err(format!("git show produced empty patch for `{change_id}`"));
        }
        let mut out_file = srx_sys::open_new_private_file(&path, &file_name)
            .map_err(|e| format!("create staged patch `{file_name}`: {e}"))?;
        out_file
            .write_all(&output.stdout)
            .and_then(|()| out_file.sync_all())
            .map_err(|e| format!("write staged patch `{file_name}`: {e}"))?;
        path
    };

    Ok((staged_file, guard))
}

/// Dispatches `srx bundle` subcommands.
pub fn cmd_bundle(cmd: BundleCommand) -> ExitCode {
    let now = now_ns();
    match cmd {
        BundleCommand::Export {
            out,
            inputs,
            change,
            repo,
            kind,
            license,
            crl_epoch,
            tainted,
            org_mdm_override,
            receipt,
            bundle_id,
            max_slice_bytes,
            signing_key,
            state_dir,
            json,
        } => {
            if inputs.is_empty() && change.is_none() {
                eprintln!("error: supply at least one --input or --change <id>");
                return ExitCode::FAILURE;
            }
            let state = state_dir.unwrap_or_else(crate::default_state_dir);
            let effective_kind =
                kind.as_deref()
                    .unwrap_or(if change.is_some() { "diff" } else { "text" });
            let mut effective_inputs = inputs;
            let mut default_bundle_id = bundle_id;
            let _staging_guard = if let Some(ref cid) = change {
                let repo_dir = repo.as_deref().unwrap_or_else(|| Path::new("."));
                match stage_change_export(cid, repo_dir, effective_kind, &state) {
                    Ok((staged_path, guard)) => {
                        effective_inputs.push(staged_path);
                        if default_bundle_id.is_none() {
                            default_bundle_id = Some(format!("change-{cid}"));
                        }
                        Some(guard)
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };
            let signer = match signing_key {
                Some(path) => match PqcCompsigSigner::from_file(&path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => PqcCompsigSigner { sk: None },
            };
            match run_bundle_export_with_signer(
                &ExportRequest {
                    inputs: &effective_inputs,
                    kind: effective_kind,
                    license_spdx: &license,
                    out_dir: &out,
                    state_dir: &state,
                    crl_epoch,
                    tainted,
                    org_mdm_override,
                    receipt_path: receipt.as_deref(),
                    bundle_id: default_bundle_id.as_deref(),
                    max_slice_bytes,
                    now_ns: now,
                },
                &signer,
            ) {
                Ok(report) => print_output(
                    &report,
                    json,
                    format!(
                        "OK: exported bundle {} ({} slice(s), scan={})",
                        report.bundle_id, report.slices, report.scan_class
                    ),
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BundleCommand::Inspect {
            src,
            verifying_key,
            json,
        } => {
            let verifier = match verifying_key {
                Some(path) => match PqcCompsigVerifier::from_file(&path) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let v_ref = verifier.as_ref().map(|v| v as &dyn DepotSigVerifier);
            match run_bundle_inspect(&src, v_ref, now) {
                Ok(report) => print_output(
                    &report,
                    json,
                    format!(
                        "OK: bundle {} v{} slices={} entries={} sig_bytes={} verified={}",
                        report.bundle_id,
                        report.format_version,
                        report.slices,
                        report.entries,
                        report.sig_bytes,
                        report.sig_verified
                    ),
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BundleCommand::Import {
            src,
            verifying_key,
            min_crl_epoch,
            crl_fresh,
            local_cargo_lock,
            revoked_keys,
            quota_bytes,
            state_dir,
            json,
        } => {
            let state = state_dir.unwrap_or_else(crate::default_state_dir);
            let verifier = match PqcCompsigVerifier::from_file(&verifying_key) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = verifier.ensure_not_revoked(revoked_keys.as_deref()) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            match run_bundle_import_with_verifier(
                &src,
                &state,
                &verifier,
                min_crl_epoch,
                crl_fresh,
                local_cargo_lock.as_deref(),
                &BTreeSet::new(),
                quota_bytes,
                now,
            ) {
                Ok(report) => print_output(
                    &report,
                    json,
                    format!(
                        "OK: imported {} (bundle={}, lane={}, state={})",
                        report.import_id, report.bundle_id, report.lane, report.state
                    ),
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BundleCommand::Promote {
            import_id,
            to,
            human_approved,
            state_dir,
            json,
        } => {
            let state = state_dir.unwrap_or_else(crate::default_state_dir);
            match run_bundle_promote(&import_id, &to, &state, human_approved, now) {
                Ok(()) => print_output(
                    &serde_json::json!({ "import_id": import_id, "state": "Promoted" }),
                    json,
                    format!("OK: promoted {import_id} to {}", to.display()),
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BundleCommand::Discard {
            import_id,
            state_dir,
            json,
        } => {
            let state = state_dir.unwrap_or_else(crate::default_state_dir);
            match run_bundle_discard(&import_id, &state, now) {
                Ok(()) => print_output(
                    &serde_json::json!({ "import_id": import_id, "state": "Discarded" }),
                    json,
                    format!("OK: discarded {import_id}"),
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        BundleCommand::Frontier { cmd } => cmd_frontier(cmd),
    }
}

fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    if hex.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, hex.len()));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_owned())?;
        let lo = (bytes[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex digit".to_owned())?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn cmd_frontier(cmd: FrontierCommand) -> ExitCode {
    match cmd {
        FrontierCommand::Export {
            workspace_id,
            head_oid,
            crdt_digest,
            signing_key,
            out,
            json,
        } => {
            let created_unix_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut waterline = SyncFrontierWaterline {
                version: 1,
                workspace_id,
                repo_head_oid_hex: head_oid.to_ascii_lowercase(),
                crdt_frontier_blake3_hex: crdt_digest.to_ascii_lowercase(),
                created_unix_secs,
                signature_hex: None,
            };
            let canonical = match waterline.canonical_unsigned_bytes() {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(sk_path) = signing_key {
                let signer = match PqcCompsigSigner::from_file(&sk_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let Some(sk) = signer.sk.as_ref() else {
                    eprintln!("error: missing signing key bytes");
                    return ExitCode::FAILURE;
                };
                let mut rand64 = [0u8; PQC_COMPSIG_SIGN_RAND_BYTES];
                let d = blake3::hash(&canonical);
                rand64[..32].copy_from_slice(d.as_bytes());
                rand64[32..48].copy_from_slice(Uuid::now_v7().as_bytes());
                let sig = match compsig_sign(sk, &canonical, PQC_FRONTIER_DOMAIN, &rand64) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                waterline.signature_hex = Some(lower_hex(&sig));
            }
            let frames = match encode_frontier_optical_frames(&waterline) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let frame_count_u8 = match u8::try_from(frames.len()) {
                Ok(n) => n,
                Err(_) => {
                    eprintln!("error: optical frontier frame count exceeds u8 range");
                    return ExitCode::FAILURE;
                }
            };
            let repo_head_short: String = waterline.repo_head_oid_hex.chars().take(12).collect();
            let surface_view = match srx_kit::OpticalFrontierSurfaceView::try_new(
                &waterline.workspace_id,
                &repo_head_short,
                frame_count_u8,
                false,
                false,
            ) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: invalid optical frontier surface view: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(out_path) = out {
                if let Err(e) = validate_frontier_cli_path(&out_path, true) {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
                let joined = format!("{}\n", frames.join("\n"));
                let parent = out_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let Some(file_name) = out_path.file_name().and_then(|s| s.to_str()) else {
                    eprintln!("error: invalid frontier output file name");
                    return ExitCode::FAILURE;
                };
                if let Ok(meta) = fs::symlink_metadata(&out_path)
                    && (meta.file_type().is_symlink() || !meta.file_type().is_file())
                {
                    eprintln!("error: refusing symlink or non-regular frontier output");
                    return ExitCode::FAILURE;
                }
                let root = match srx_sys::ensure_clean_dir(parent, "frontier-out-dir") {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("error: prepare frontier output dir: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                if let Err(e) = srx_sys::OsFs::write_atomic_under(
                    &srx_sys::NativeFs,
                    &root,
                    file_name,
                    joined.as_bytes(),
                ) {
                    eprintln!("error: write frontier frames: {e}");
                    return ExitCode::FAILURE;
                }
            }
            let text = frames.join("\n");
            print_output(
                &serde_json::json!({
                    "workspace_id": waterline.workspace_id,
                    "signed": waterline.signature_hex.is_some(),
                    "frame_count": frames.len(),
                    "summary_line": surface_view.summary_line(),
                    "frames": frames,
                }),
                json,
                text,
            )
        }
        FrontierCommand::Import {
            mut frames,
            input_file,
            verifying_key,
            revoked_keys,
            require_signature,
            json,
        } => {
            if let Some(path) = input_file {
                let content = match read_frontier_input_file(&path) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("error: read frontier file: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                for line in content.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        frames.push(trimmed.to_owned());
                    }
                }
            }
            let waterline = match decode_frontier_optical_frames(&frames) {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let canonical = match waterline.canonical_unsigned_bytes() {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let verified = match (&waterline.signature_hex, verifying_key) {
                (None, None) if !require_signature => false,
                (None, _) => {
                    eprintln!("error: SyncFrontier waterline is unsigned");
                    return ExitCode::FAILURE;
                }
                (Some(_), None) => {
                    eprintln!(
                        "error: --verifying-key is required to verify signed SyncFrontier waterline"
                    );
                    return ExitCode::FAILURE;
                }
                (Some(sig_hex), Some(vk_path)) => {
                    let verifier = match PqcCompsigVerifier::from_file(&vk_path) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("error: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    if let Err(e) = verifier.ensure_not_revoked(revoked_keys.as_deref()) {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                    let sig = match decode_hex_fixed::<DEPOT_COMPSIG_BYTES>(sig_hex) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("error: invalid signature hex: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    match compsig_verify(&verifier.vk, &canonical, PQC_FRONTIER_DOMAIN, &sig) {
                        Ok(true) => true,
                        Ok(false) => {
                            eprintln!("error: SyncFrontier G17.5 signature verification failed");
                            return ExitCode::FAILURE;
                        }
                        Err(e) => {
                            eprintln!("error: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            };
            let frame_count_u8 = match u8::try_from(frames.len()) {
                Ok(n) => n,
                Err(_) => {
                    eprintln!("error: optical frontier frame count exceeds u8 range");
                    return ExitCode::FAILURE;
                }
            };
            let repo_head_short: String = waterline.repo_head_oid_hex.chars().take(12).collect();
            let surface_view = match srx_kit::OpticalFrontierSurfaceView::try_new(
                &waterline.workspace_id,
                &repo_head_short,
                frame_count_u8,
                verified,
                false,
            ) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: invalid optical frontier surface view: {e}");
                    return ExitCode::FAILURE;
                }
            };
            print_output(
                &serde_json::json!({
                    "workspace_id": waterline.workspace_id,
                    "repo_head_oid_hex": waterline.repo_head_oid_hex,
                    "crdt_frontier_blake3_hex": waterline.crdt_frontier_blake3_hex,
                    "created_unix_secs": waterline.created_unix_secs,
                    "frame_count": frames.len(),
                    "summary_line": surface_view.summary_line(),
                    "signature_verified": verified,
                }),
                json,
                format!(
                    "OK: frontier {} head={} verified={verified}",
                    waterline.workspace_id, waterline.repo_head_oid_hex
                ),
            )
        }
    }
}

/// Dispatches `srx depot` subcommands.
pub fn cmd_depot(cmd: DepotCommand) -> ExitCode {
    let now = now_ns();
    match cmd {
        DepotCommand::Sync {
            src,
            to,
            verifying_key,
            min_crl_epoch,
            crl_fresh,
            local_cargo_lock,
            revoked_keys,
            state_dir,
            json,
        } => {
            let state = state_dir.unwrap_or_else(crate::default_state_dir);
            let verifier = match PqcCompsigVerifier::from_file(&verifying_key) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = verifier.ensure_not_revoked(revoked_keys.as_deref()) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            match run_depot_sync_with_verifier(
                &src,
                &to,
                &state,
                &verifier,
                min_crl_epoch,
                crl_fresh,
                local_cargo_lock.as_deref(),
                &BTreeSet::new(),
                now,
            ) {
                Ok(report) => print_output(
                    &report,
                    json,
                    format!(
                        "OK: depot sync {} (lane={}, state={})",
                        report.import_id, report.lane, report.state
                    ),
                ),
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn read_frontier_input_file(path: &Path) -> Result<String, String> {
    validate_frontier_cli_path(path, false)?;
    let bytes = srx_sys::read_regular_file_capped(path, MAX_FRONTIER_INPUT_BYTES, "frontier input")
        .map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|e| format!("frontier input is not valid UTF-8: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_sys::{
        DEPOT_MANIFEST_FILE, DEPOT_MAX_MANIFEST_BYTES, compute_manifest_commitment_xof48,
    };

    struct TestSigner;
    impl DepotSigSigner for TestSigner {
        fn sign_manifest(
            &self,
            _manifest_bytes: &[u8],
        ) -> Result<[u8; DEPOT_COMPSIG_BYTES], SysError> {
            Ok([0x77u8; DEPOT_COMPSIG_BYTES])
        }
    }

    struct TestVerifier;
    impl DepotSigVerifier for TestVerifier {
        fn verify_manifest(
            &self,
            _manifest_bytes: &[u8],
            sig_bytes: &[u8],
        ) -> Result<(), SysError> {
            if sig_bytes.len() == DEPOT_COMPSIG_BYTES {
                Ok(())
            } else {
                Err(SysError::Io("bad sig".to_owned()))
            }
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "srx-airgap-unit-{tag}-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        let _ = fs::create_dir_all(&p);
        p
    }

    #[test]
    fn doctor_airgap_exit_code_precedence_and_advisory() {
        let clean = evaluate_airgap_doctor(&AirgapDoctorInputs {
            active_route_or_iface: false,
            can_enforce_airgap_alone: true,
            advisory_mode: false,
            ambient_egress_keys: vec![],
            radio_advisory: HostRadioAdvisory::Clear,
        });
        assert_eq!(clean.exit_code, 0);

        let radio = evaluate_airgap_doctor(&AirgapDoctorInputs {
            active_route_or_iface: false,
            can_enforce_airgap_alone: true,
            advisory_mode: false,
            ambient_egress_keys: vec![],
            radio_advisory: HostRadioAdvisory::Active,
        });
        assert_eq!(radio.exit_code, 11);

        let egress = evaluate_airgap_doctor(&AirgapDoctorInputs {
            active_route_or_iface: false,
            can_enforce_airgap_alone: true,
            advisory_mode: false,
            ambient_egress_keys: vec!["HTTP_PROXY".to_owned()],
            radio_advisory: HostRadioAdvisory::Active,
        });
        assert_eq!(egress.exit_code, 12);

        let tier = evaluate_airgap_doctor(&AirgapDoctorInputs {
            active_route_or_iface: false,
            can_enforce_airgap_alone: false,
            advisory_mode: false,
            ambient_egress_keys: vec!["HTTP_PROXY".to_owned()],
            radio_advisory: HostRadioAdvisory::Active,
        });
        assert_eq!(tier.exit_code, 10);

        let tier_adv = evaluate_airgap_doctor(&AirgapDoctorInputs {
            active_route_or_iface: false,
            can_enforce_airgap_alone: false,
            advisory_mode: true,
            ambient_egress_keys: vec![],
            radio_advisory: HostRadioAdvisory::Clear,
        });
        assert_eq!(tier_adv.exit_code, 0);
        assert!(
            tier_adv
                .findings
                .iter()
                .any(|f| f.rule_id == "SRX-AIRGAP-SANDBOX-TIER" && f.level == "warning")
        );

        let route = evaluate_airgap_doctor(&AirgapDoctorInputs {
            active_route_or_iface: true,
            can_enforce_airgap_alone: false,
            advisory_mode: false,
            ambient_egress_keys: vec!["HTTP_PROXY".to_owned()],
            radio_advisory: HostRadioAdvisory::Active,
        });
        assert_eq!(route.exit_code, 13);
    }

    #[test]
    fn scanner_catches_encoded_secrets_and_opaque_bytes() -> Result<(), String> {
        let base = temp_dir("scan");
        let cases = [
            ("pct.txt", "key=ghp%5fabcdef1234567890"),
            ("uni.txt", "key=\\u0067hp_abcdef1234567890"),
            ("hex.txt", "6768705f616263646566313233343536"),
            ("b64.txt", "Z2hwX2FiY2RlZjEyMzQ1Njc4OTA="),
        ];
        for (name, body) in cases {
            let p = base.join(name);
            fs::write(&p, body).map_err(|e| e.to_string())?;
            assert_eq!(
                scan_files_for_export(&[p])?,
                ExportScanClass::MatchedSecret,
                "expected secret match for {name}"
            );
        }

        let bin = base.join("model.bin");
        fs::write(&bin, [0u8, 1, 2, 3]).map_err(|e| e.to_string())?;
        assert_eq!(
            scan_files_for_export(&[bin])?,
            ExportScanClass::OpaqueUnscannable
        );

        let clean = base.join("clean.txt");
        fs::write(&clean, "hello sharbh offline mode").map_err(|e| e.to_string())?;
        assert_eq!(scan_files_for_export(&[clean])?, ExportScanClass::Clean);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn strip_terminal_hazards_removes_ansi_bidi_and_controls() {
        let dirty = "\x1b[31mred\x1b[0m\x1b]0;title\x07\u{202E}rtl\x08\n\tok";
        let clean = strip_terminal_hazards(dirty);
        assert_eq!(clean, "redrtl\n\tok");
    }

    #[test]
    fn adr0034_airgap_guards_cover_fillers_separators_and_tag_chars() {
        assert_eq!(
            strip_terminal_hazards("a\u{180E}\u{2028}\u{3164}\u{FFA0}\u{FFF9}\u{E0061}\n\tb"),
            "a\n\tb"
        );
        for ch in [
            '\u{E0001}',
            '\u{E007F}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{202E}',
            '\x07',
        ] {
            assert!(
                is_invisible_or_control(ch),
                "expected invisible or control: U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_invisible_or_control('a'));
        assert!(!is_invisible_or_control('/'));
    }

    #[test]
    fn classify_lane_checks_local_lock_spdx_and_external_data() -> Result<(), String> {
        let base = temp_dir("lane");
        let sha_crate = "aa".repeat(32);
        let sha_model = "bb".repeat(32);
        let lock = base.join("Cargo.lock");
        fs::write(&lock, format!("checksum = \"{sha_crate}\"\n")).map_err(|e| e.to_string())?;
        let local_locks = parse_local_cargo_lock_checksums(&lock)?;

        let crate_manifest = DepotManifest {
            format_version: 1,
            bundle_id: "b1".to_owned(),
            created_unix_ns: 1,
            export_ttl_ns: 10,
            export_scan_class: "Clean".to_owned(),
            manifest_commitment_xof48: "cc".repeat(48),
            crl_epoch: 1,
            slices: vec![srx_sys::DepotSlice {
                name: "part-0001.bin".to_owned(),
                byte_len: 10,
                blake3_hex: "dd".repeat(32),
                sha256_hex: sha_crate.clone(),
            }],
            entries: vec![srx_sys::DepotEntry {
                kind: "crate".to_owned(),
                path: "foo.crate".to_owned(),
                license_spdx: "MIT".to_owned(),
                slice_ref: "part-0001.bin".to_owned(),
                extra_slices: Vec::new(),
            }],
        };
        assert_eq!(
            classify_import_lane(&crate_manifest, &local_locks, &BTreeSet::new(), true)?,
            QuarantineLane::AutoPinned
        );
        // Stale CRL blocks Lane A auto-promote.
        assert_eq!(
            classify_import_lane(&crate_manifest, &local_locks, &BTreeSet::new(), false)?,
            QuarantineLane::Hardened
        );
        // Disallowed GPL SPDX rejected.
        let mut bad_spdx = crate_manifest.clone();
        bad_spdx.entries[0].license_spdx = "GPL-3.0-only".to_owned();
        assert!(classify_import_lane(&bad_spdx, &local_locks, &BTreeSet::new(), true).is_err());

        // Multi-file ONNX external data blocked from Lane A.
        let mut ext_pins = BTreeSet::new();
        ext_pins.insert(sha_model.clone());
        let mut ext_manifest = crate_manifest;
        ext_manifest.slices[0].sha256_hex = sha_model;
        ext_manifest.entries[0].kind = "model".to_owned();
        ext_manifest.entries[0].path = "weights.onnx.data".to_owned();
        assert_eq!(
            classify_import_lane(&ext_manifest, &local_locks, &ext_pins, true)?,
            QuarantineLane::Hardened
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn usb_failure_preserves_receipt_and_sync_lifecycle_works() -> Result<(), String> {
        let base = temp_dir("lifecycle");
        let state = base.join("state");
        let input = base.join("note.txt");
        fs::write(&input, "clean text payload").map_err(|e| e.to_string())?;
        let now = 2_000_000_000_000i64;

        // First test clean export -> inspect -> import -> promote -> discard lifecycle.
        let media = base.join("media");
        let rep = run_bundle_export_with_signer(
            &ExportRequest {
                inputs: std::slice::from_ref(&input),
                kind: "text",
                license_spdx: "Apache-2.0",
                out_dir: &media,
                state_dir: &state,
                crl_epoch: 2,
                tainted: false,
                org_mdm_override: false,
                receipt_path: None,
                bundle_id: None,
                max_slice_bytes: None,
                now_ns: now,
            },
            &TestSigner,
        )?;
        assert_eq!(rep.scan_class, "Clean");
        assert!(!rep.receipt_consumed);

        let ins = run_bundle_inspect(&media, Some(&TestVerifier), now)?;
        assert_eq!(ins.bundle_id, rep.bundle_id);
        assert!(ins.sig_verified);

        let imp = run_bundle_import_with_verifier(
            &media,
            &state,
            &TestVerifier,
            2,
            true,
            None,
            &BTreeSet::new(),
            10_000_000,
            now,
        )?;
        assert_eq!(imp.lane, QuarantineLane::HumanReview as u8);
        assert!(
            run_bundle_promote(&imp.import_id, &base.join("out_bad"), &state, false, now).is_err()
        );
        run_bundle_promote(&imp.import_id, &base.join("out_ok"), &state, true, now)?;

        let imp2 = run_bundle_import_with_verifier(
            &media,
            &state,
            &TestVerifier,
            2,
            true,
            None,
            &BTreeSet::new(),
            10_000_000,
            now,
        )?;
        run_bundle_discard(&imp2.import_id, &state, now)?;

        // Opaque export failing on USB copy target must NOT consume the receipt.
        let bin = base.join("blob.bin");
        let bin_bytes = [0u8, 1, 2, 3];
        fs::write(&bin, bin_bytes).map_err(|e| e.to_string())?;
        let bad_media = base.join("file-not-dir");
        fs::write(&bad_media, b"obstacle").map_err(|e| e.to_string())?;
        let rcpt_path = base.join("rcpt.json");
        let bin_slice = srx_sys::DepotSlice {
            name: "part-0001.bin".to_owned(),
            byte_len: bin_bytes.len() as u64,
            blake3_hex: blake3::hash(&bin_bytes).to_hex().to_string(),
            sha256_hex: lower_hex(&Sha256::digest(bin_bytes)),
        };
        let bin_entry = srx_sys::DepotEntry {
            kind: "model".to_owned(),
            path: "blob.bin".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            slice_ref: "part-0001.bin".to_owned(),
            extra_slices: Vec::new(),
        };
        let commit_dummy = compute_manifest_commitment_xof48(
            "rcpt-preserve-1",
            now - 1000,
            DEFAULT_EXPORT_TTL_NS,
            "OpaqueUnscannable",
            1,
            &[bin_slice],
            &[bin_entry],
            Some("rcpt-preserve-1"),
        );
        let rcpt = AirgapExportReceipt {
            receipt_id: "rcpt-preserve-1".to_owned(),
            manifest_commitment_xof48: commit_dummy,
            issuer_key_id: "org-mdm-key-1".to_owned(),
            org_mdm_authorized: true,
            created_unix_ns: now - 1000,
            export_ttl_ns: DEFAULT_EXPORT_TTL_NS,
        };
        fs::write(
            &rcpt_path,
            serde_json::to_string(&rcpt).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let fail_err = run_bundle_export_with_signer(
            &ExportRequest {
                inputs: &[bin],
                kind: "model",
                license_spdx: "Apache-2.0",
                out_dir: &bad_media,
                state_dir: &state,
                crl_epoch: 1,
                tainted: false,
                org_mdm_override: true,
                receipt_path: Some(&rcpt_path),
                bundle_id: Some("rcpt-preserve-1"),
                max_slice_bytes: None,
                now_ns: now,
            },
            &TestSigner,
        )
        .err()
        .ok_or_else(|| "expected media copy failure".to_owned())?;
        assert!(
            fail_err.contains("copy sealed bundle to media failed"),
            "expected media copy error, got: {fail_err}"
        );
        let store = open_kernel_store(&state)?;
        assert!(
            !store
                .is_export_receipt_consumed("rcpt-preserve-1")
                .map_err(|e| e.to_string())?
        );
        drop(store);

        // Oversized manifest rejected by inspect.
        let big = base.join("big");
        fs::create_dir_all(&big).map_err(|e| e.to_string())?;
        fs::write(
            big.join(DEPOT_MANIFEST_FILE),
            vec![b'a'; (DEPOT_MAX_MANIFEST_BYTES + 1) as usize],
        )
        .map_err(|e| e.to_string())?;
        assert!(run_bundle_inspect(&big, None, now).is_err());

        // depot sync auto-promotes Lane A exact local pin.
        let crate_file = base.join("dep.crate");
        let crate_bytes = b"fake-crate-payload";
        fs::write(&crate_file, crate_bytes).map_err(|e| e.to_string())?;
        let crate_sha = lower_hex(&Sha256::digest(crate_bytes));
        let lock = base.join("Cargo.lock");
        fs::write(&lock, format!("checksum = \"{crate_sha}\"\n")).map_err(|e| e.to_string())?;
        let crate_media = base.join("crate_media");
        let _ = run_bundle_export_with_signer(
            &ExportRequest {
                inputs: &[crate_file],
                kind: "crate",
                license_spdx: "MIT",
                out_dir: &crate_media,
                state_dir: &state,
                crl_epoch: 2,
                tainted: false,
                org_mdm_override: false,
                receipt_path: None,
                bundle_id: None,
                max_slice_bytes: None,
                now_ns: now,
            },
            &TestSigner,
        )?;
        let synced = run_depot_sync_with_verifier(
            &crate_media,
            &base.join("synced_out"),
            &state,
            &TestVerifier,
            2,
            true,
            Some(&lock),
            &BTreeSet::new(),
            now,
        )?;
        assert_eq!(synced.lane, QuarantineLane::AutoPinned as u8);
        assert_eq!(synced.state, "Promoted");

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn multi_slice_lane_a_pin_bypass_blocked_and_missing_extra_rejected() -> Result<(), String> {
        let sha_crate = "aa".repeat(32);
        let sha_extra = "ee".repeat(32);
        let mut lock_pins = BTreeSet::new();
        lock_pins.insert(sha_crate.clone());
        let mut model_pins = BTreeSet::new();
        model_pins.insert(sha_crate.clone());

        for kind in ["crate", "model", "shulni"] {
            let manifest = DepotManifest {
                format_version: 1,
                bundle_id: "b-multi-pin".to_owned(),
                created_unix_ns: 1,
                export_ttl_ns: 10,
                export_scan_class: "Clean".to_owned(),
                manifest_commitment_xof48: "cc".repeat(48),
                crl_epoch: 1,
                slices: vec![
                    srx_sys::DepotSlice {
                        name: "part-0001.bin".to_owned(),
                        byte_len: 10,
                        blake3_hex: "dd".repeat(32),
                        sha256_hex: sha_crate.clone(),
                    },
                    srx_sys::DepotSlice {
                        name: "part-0002.bin".to_owned(),
                        byte_len: 10,
                        blake3_hex: "ff".repeat(32),
                        sha256_hex: sha_extra.clone(),
                    },
                ],
                entries: vec![srx_sys::DepotEntry {
                    kind: kind.to_owned(),
                    path: "artifact.bin".to_owned(),
                    license_spdx: "Apache-2.0".to_owned(),
                    slice_ref: "part-0001.bin".to_owned(),
                    extra_slices: vec!["part-0002.bin".to_owned()],
                }],
            };
            assert_eq!(
                classify_import_lane(&manifest, &lock_pins, &model_pins, true)?,
                QuarantineLane::Hardened,
                "multi-slice {kind} must not auto-promote via Lane A"
            );

            let mut missing_extra = manifest;
            missing_extra.entries[0].extra_slices = vec!["part-9999.bin".to_owned()];
            assert!(classify_import_lane(&missing_extra, &lock_pins, &model_pins, true).is_err());
        }
        Ok(())
    }

    #[test]
    fn pqc_key_and_revocation_loaders_fail_closed() -> Result<(), String> {
        let base = temp_dir("pqc-loaders");

        let zero_sk = base.join("zero_sk.bin");
        fs::write(&zero_sk, vec![0u8; PQC_COMPSIG_SK_BYTES]).map_err(|e| e.to_string())?;
        assert!(PqcCompsigSigner::from_file(&zero_sk).is_err());

        let zero_vk = base.join("zero_vk.bin");
        fs::write(&zero_vk, vec![0u8; PQC_COMPSIG_VK_BYTES]).map_err(|e| e.to_string())?;
        assert!(PqcCompsigVerifier::from_file(&zero_vk).is_err());

        let big_sk = base.join("big_sk.bin");
        fs::write(&big_sk, vec![0x11u8; PQC_COMPSIG_SK_BYTES + 1]).map_err(|e| e.to_string())?;
        assert!(PqcCompsigSigner::from_file(&big_sk).is_err());

        let good_sk_path = base.join("good_sk.bin");
        fs::write(&good_sk_path, vec![0x33u8; PQC_COMPSIG_SK_BYTES]).map_err(|e| e.to_string())?;
        let signer = PqcCompsigSigner::from_file(&good_sk_path)?;
        drop(signer);

        let good_vk_path = base.join("good_vk.bin");
        fs::write(&good_vk_path, vec![0x22u8; PQC_COMPSIG_VK_BYTES]).map_err(|e| e.to_string())?;
        let verifier = PqcCompsigVerifier::from_file(&good_vk_path)?;

        let big_revoked = base.join("big_revoked.txt");
        fs::write(
            &big_revoked,
            vec![b'a'; (srx_sys::DEPOT_MAX_REVOKED_KEYS_BYTES + 1) as usize],
        )
        .map_err(|e| e.to_string())?;
        assert!(verifier.ensure_not_revoked(Some(&big_revoked)).is_err());

        #[cfg(unix)]
        {
            let sym_vk = base.join("sym_vk.bin");
            std::os::unix::fs::symlink(&good_vk_path, &sym_vk).map_err(|e| e.to_string())?;
            assert!(PqcCompsigVerifier::from_file(&sym_vk).is_err());

            let sym_sk = base.join("sym_sk.bin");
            std::os::unix::fs::symlink(&good_vk_path, &sym_sk).map_err(|e| e.to_string())?;
            assert!(PqcCompsigSigner::from_file(&sym_sk).is_err());

            let revoked_real = base.join("revoked_real.txt");
            fs::write(&revoked_real, "\n").map_err(|e| e.to_string())?;
            let sym_revoked = base.join("sym_revoked.txt");
            std::os::unix::fs::symlink(&revoked_real, &sym_revoked).map_err(|e| e.to_string())?;
            assert!(verifier.ensure_not_revoked(Some(&sym_revoked)).is_err());
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn export_promote_and_discard_enforce_integrity_collisions_and_no_symlink() -> Result<(), String>
    {
        let base = temp_dir("promote-sec");
        let state = base.join("state");
        let now = 3_000_000_000_000i64;

        // Unsafe bundle_id rejected without creating depot-staging entry.
        let note = base.join("note.txt");
        fs::write(&note, "hello clean world").map_err(|e| e.to_string())?;
        assert!(
            run_bundle_export_with_signer(
                &ExportRequest {
                    inputs: std::slice::from_ref(&note),
                    kind: "text",
                    license_spdx: "Apache-2.0",
                    out_dir: &base.join("bad_out"),
                    state_dir: &state,
                    crl_epoch: 1,
                    tainted: false,
                    org_mdm_override: false,
                    receipt_path: None,
                    bundle_id: Some("../escape"),
                    max_slice_bytes: None,
                    now_ns: now,
                },
                &TestSigner,
            )
            .is_err()
        );
        assert!(!state.join("depot-staging").exists());

        // Unsafe import_id rejected by promote and discard.
        assert!(run_bundle_promote("../escape", &base.join("out"), &state, true, now).is_err());
        assert!(run_bundle_discard("../escape", &state, now).is_err());

        // Multi-slice Lane C streaming promote succeeds byte-for-byte with 0600 permissions.
        let multi_in = base.join("multi.bin");
        let mut multi_bytes = Vec::with_capacity(10_000);
        for i in 0..10_000u32 {
            multi_bytes.push(if i % 64 == 63 {
                b'\n'
            } else {
                b'a' + (i % 26) as u8
            });
        }
        fs::write(&multi_in, &multi_bytes).map_err(|e| e.to_string())?;
        let multi_media = base.join("multi_media");
        let _ = run_bundle_export_with_signer(
            &ExportRequest {
                inputs: std::slice::from_ref(&multi_in),
                kind: "crate",
                license_spdx: "MIT",
                out_dir: &multi_media,
                state_dir: &state,
                crl_epoch: 1,
                tainted: false,
                org_mdm_override: false,
                receipt_path: None,
                bundle_id: Some("multi-lane-c-1"),
                max_slice_bytes: Some(3_000),
                now_ns: now,
            },
            &TestSigner,
        )?;
        let multi_imp = run_bundle_import_with_verifier(
            &multi_media,
            &state,
            &TestVerifier,
            1,
            true,
            None,
            &BTreeSet::new(),
            10_000_000,
            now,
        )?;
        assert_eq!(multi_imp.lane, QuarantineLane::Hardened as u8);
        let multi_out = base.join("multi_out");
        run_bundle_promote(&multi_imp.import_id, &multi_out, &state, true, now)?;
        let reassembled = fs::read(multi_out.join("multi.bin")).map_err(|e| e.to_string())?;
        assert_eq!(reassembled, multi_bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(multi_out.join("multi.bin"))
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Tampered quarantine slice fails promote, cleans up output, and keeps state Verified.
        let tamper_imp = run_bundle_import_with_verifier(
            &multi_media,
            &state,
            &TestVerifier,
            1,
            true,
            None,
            &BTreeSet::new(),
            10_000_000,
            now,
        )?;
        let tampered_slice = state
            .join("quarantine")
            .join(&tamper_imp.import_id)
            .join("slices/part-0002.bin");
        let mut sbytes = fs::read(&tampered_slice).map_err(|e| e.to_string())?;
        sbytes[0] ^= 0xFF;
        fs::write(&tampered_slice, &sbytes).map_err(|e| e.to_string())?;
        let tamper_out = base.join("tamper_out");
        assert!(run_bundle_promote(&tamper_imp.import_id, &tamper_out, &state, true, now).is_err());
        assert!(!tamper_out.exists());
        let store = open_kernel_store(&state)?;
        let rec = store
            .get_quarantine_import(&tamper_imp.import_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "missing tamper_imp record".to_owned())?;
        assert_eq!(rec.state, "Verified");

        // Colliding entry basenames (a/same.txt + b/same.txt) rejected before creating dst_dir.
        let collide_id = "imp-collide-1";
        let q_collide = state.join("quarantine").join(collide_id);
        let q_collide_slices = q_collide.join("slices");
        fs::create_dir_all(&q_collide_slices).map_err(|e| e.to_string())?;
        let payload_a = b"alpha";
        let payload_b = b"bravo";
        fs::write(q_collide_slices.join("part-0001.bin"), payload_a).map_err(|e| e.to_string())?;
        fs::write(q_collide_slices.join("part-0002.bin"), payload_b).map_err(|e| e.to_string())?;
        let collide_manifest = DepotManifest {
            format_version: 1,
            bundle_id: "bnd-collide-1".to_owned(),
            created_unix_ns: now - 1000,
            export_ttl_ns: DEFAULT_EXPORT_TTL_NS,
            export_scan_class: "Clean".to_owned(),
            manifest_commitment_xof48: "aa".repeat(48),
            crl_epoch: 1,
            slices: vec![
                srx_sys::DepotSlice {
                    name: "part-0001.bin".to_owned(),
                    byte_len: payload_a.len() as u64,
                    blake3_hex: blake3::hash(payload_a).to_hex().to_string(),
                    sha256_hex: lower_hex(&Sha256::digest(payload_a)),
                },
                srx_sys::DepotSlice {
                    name: "part-0002.bin".to_owned(),
                    byte_len: payload_b.len() as u64,
                    blake3_hex: blake3::hash(payload_b).to_hex().to_string(),
                    sha256_hex: lower_hex(&Sha256::digest(payload_b)),
                },
            ],
            entries: vec![
                srx_sys::DepotEntry {
                    kind: "text".to_owned(),
                    path: "a/same.txt".to_owned(),
                    license_spdx: "Apache-2.0".to_owned(),
                    slice_ref: "part-0001.bin".to_owned(),
                    extra_slices: Vec::new(),
                },
                srx_sys::DepotEntry {
                    kind: "text".to_owned(),
                    path: "b/same.txt".to_owned(),
                    license_spdx: "Apache-2.0".to_owned(),
                    slice_ref: "part-0002.bin".to_owned(),
                    extra_slices: Vec::new(),
                },
            ],
        };
        fs::write(
            q_collide.join(DEPOT_MANIFEST_FILE),
            toml::to_string(&collide_manifest).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        store
            .upsert_quarantine_import(&QuarantineImportRecord {
                import_id: collide_id.to_owned(),
                bundle_id: "bnd-collide-1".to_owned(),
                lane: QuarantineLane::HumanReview as u8,
                state: "Verified".to_owned(),
                crl_epoch: 1,
                byte_size: (payload_a.len() + payload_b.len()) as u64,
                created_unix_ns: now,
                updated_unix_ns: now,
            })
            .map_err(|e| e.to_string())?;
        drop(store);
        let collide_out = base.join("collide_out");
        assert!(run_bundle_promote(collide_id, &collide_out, &state, true, now).is_err());
        assert!(!collide_out.exists());

        #[cfg(unix)]
        {
            // Symlink dst_dir rejected without clobbering outside dir.
            let outside_dir = base.join("outside_dir");
            fs::create_dir_all(&outside_dir).map_err(|e| e.to_string())?;
            let sym_dst = base.join("sym_dst");
            std::os::unix::fs::symlink(&outside_dir, &sym_dst).map_err(|e| e.to_string())?;
            assert!(
                run_bundle_promote(&tamper_imp.import_id, &sym_dst, &state, true, now).is_err()
            );

            // Symlink destination file rejected without clobbering outside file.
            let ok_imp = run_bundle_import_with_verifier(
                &multi_media,
                &state,
                &TestVerifier,
                1,
                true,
                None,
                &BTreeSet::new(),
                10_000_000,
                now,
            )?;
            let outside_file = base.join("keep_me.bin");
            fs::write(&outside_file, b"keep-outside").map_err(|e| e.to_string())?;
            let dst_with_sym = base.join("dst_with_sym");
            fs::create_dir_all(&dst_with_sym).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&outside_file, dst_with_sym.join("multi.bin"))
                .map_err(|e| e.to_string())?;
            assert!(
                run_bundle_promote(&ok_imp.import_id, &dst_with_sym, &state, true, now).is_err()
            );
            assert_eq!(fs::read(&outside_file).ok(), Some(b"keep-outside".to_vec()));

            // Symlink quarantine dir rejected by discard without deleting target contents.
            let sym_q_id = "imp-sym-discard-1";
            let real_target = base.join("real_discard_target");
            fs::create_dir_all(&real_target).map_err(|e| e.to_string())?;
            let sentinel = real_target.join("keep.txt");
            fs::write(&sentinel, b"do-not-delete").map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&real_target, state.join("quarantine").join(sym_q_id))
                .map_err(|e| e.to_string())?;
            let sym_store = open_kernel_store(&state)?;
            sym_store
                .upsert_quarantine_import(&QuarantineImportRecord {
                    import_id: sym_q_id.to_owned(),
                    bundle_id: "bnd-sym-discard-1".to_owned(),
                    lane: QuarantineLane::HumanReview as u8,
                    state: "Verified".to_owned(),
                    crl_epoch: 1,
                    byte_size: 1,
                    created_unix_ns: now,
                    updated_unix_ns: now,
                })
                .map_err(|e| e.to_string())?;
            drop(sym_store);
            assert!(run_bundle_discard(sym_q_id, &state, now).is_err());
            assert_eq!(fs::read(&sentinel).ok(), Some(b"do-not-delete".to_vec()));
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn read_frontier_input_file_enforces_cap_and_rejects_symlinks() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("srx-airgap-frontier-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

        let ok_path = dir.join("frames.txt");
        fs::write(&ok_path, "frame-1\nframe-2\n").map_err(|e| e.to_string())?;
        assert_eq!(read_frontier_input_file(&ok_path)?, "frame-1\nframe-2\n");

        let oversized = dir.join("oversized.txt");
        fs::write(
            &oversized,
            vec![b'a'; (MAX_FRONTIER_INPUT_BYTES as usize) + 1],
        )
        .map_err(|e| e.to_string())?;
        assert!(read_frontier_input_file(&oversized).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&ok_path, &link).map_err(|e| e.to_string())?;
            assert!(read_frontier_input_file(&link).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn strip_terminal_hazards_blocks_dcs_pm_apc_sos_nf_and_preserves_prose_after_unclosed_csi() {
        assert_eq!(strip_terminal_hazards("\x1bP1$q\x1b\\ok"), "ok");
        assert_eq!(strip_terminal_hazards("\x1b^secret\x1b\\ok"), "ok");
        assert_eq!(strip_terminal_hazards("\x1b_app\x1b\\ok"), "ok");
        assert_eq!(strip_terminal_hazards("\x1bXsos\x1b\\ok"), "ok");
        assert_eq!(strip_terminal_hazards("\u{009B}31mred\u{009B}0m"), "red");
        assert_eq!(strip_terminal_hazards("\u{009D}0;title\u{009C}ok"), "ok");
        assert_eq!(strip_terminal_hazards("\x1b(Bhello"), "hello");
        assert_eq!(strip_terminal_hazards("\x1b[12\nkeep"), "\nkeep");
        assert_eq!(strip_terminal_hazards("\x1bkeep"), "keep");
        assert_eq!(strip_terminal_hazards("a\u{FE0F}\u{E0100}b"), "ab");
    }

    #[test]
    fn is_safe_id_rejects_leading_dash_trailing_dot_and_colon() {
        for bad in ["-rf", "id.", "a:b", "CON", ".dot"] {
            assert!(!is_safe_id(bad), "expected rejection for {bad:?}");
        }
        assert!(is_safe_id("bundle-01_ok.v2"));
    }

    #[test]
    fn rejects_unicode_tags_variation_selectors_and_creates_0700_dir() -> Result<(), String> {
        assert!(!is_safe_id("bundle\u{E0001}"));
        assert!(!is_safe_dest_filename("file\u{FE0F}.txt"));
        assert!(validate_clean_path(Path::new("dir\u{E0020}/x"), "test").is_err());

        let base = std::env::temp_dir().join(format!("srx-airgap-0700-{}", Uuid::now_v7()));
        let sub = base.join("private");
        assert!(ensure_regular_dir(&sub, true, "private")?);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&sub)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn frontier_cli_path_validator_rejects_traversal_blank_invisibles_and_reserved_stems() {
        for bad in [
            "   ",
            "bad\u{202E}file",
            "CONIN$/frames.txt",
            "NUL",
            "con .txt",
        ] {
            assert!(
                validate_frontier_cli_path(Path::new(bad), true).is_err(),
                "expected output rejection for {bad:?}"
            );
            assert!(
                validate_frontier_cli_path(Path::new(bad), false).is_err(),
                "expected input rejection for {bad:?}"
            );
        }
        assert!(validate_frontier_cli_path(Path::new("../escape"), true).is_err());
        assert!(validate_frontier_cli_path(Path::new("../escape"), false).is_ok());
        assert!(validate_frontier_cli_path(Path::new("dir/frames.txt"), true).is_ok());
        assert!(validate_frontier_cli_path(Path::new("dir/frames.txt"), false).is_ok());
    }

    #[test]
    fn validate_clean_path_rejects_blank_and_windows_reserved_segments() {
        for bad in [
            "   ",
            "CONIN$/out",
            "CONOUT$",
            "dir/NUL/x",
            "com0",
            "lpt0.txt",
            "dir/con .txt",
        ] {
            assert!(
                validate_clean_path(Path::new(bad), "test").is_err(),
                "expected validate_clean_path rejection for {bad:?}"
            );
        }
        assert!(validate_clean_path(Path::new("dir/console-01"), "test").is_ok());
    }

    #[test]
    fn airgap_path_validators_and_lock_checksums_fail_closed_on_dash_oversize_vs_and_zero_hash()
    -> Result<(), String> {
        let oversized = format!("/tmp/{}", "a".repeat(MAX_AIRGAP_PATH_BYTES));
        for bad in ["-out", "  --in", "/tmp/vs\u{E0100}dir", oversized.as_str()] {
            assert!(
                validate_frontier_cli_path(Path::new(bad), true).is_err(),
                "expected frontier output rejection for {bad:?}"
            );
            assert!(
                validate_frontier_cli_path(Path::new(bad), false).is_err(),
                "expected frontier input rejection for {bad:?}"
            );
            assert!(
                validate_clean_path(Path::new(bad), "test").is_err(),
                "expected validate_clean_path rejection for {bad:?}"
            );
        }

        let base = temp_dir("lock-zero-hash");
        let lock_path = base.join("Cargo.lock");
        let zero = "0".repeat(64);
        let valid = "a".repeat(64);
        fs::write(
            &lock_path,
            format!("checksum = \"{zero}\"\nchecksum = \"{valid}\"\n"),
        )
        .map_err(|e| e.to_string())?;
        let parsed = parse_local_cargo_lock_checksums(&lock_path)?;
        assert_eq!(parsed.len(), 1);
        assert!(parsed.contains(&valid));
        assert!(!parsed.contains(&zero));
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
