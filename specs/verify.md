# Normative Specification: Verification Lanes, STE-100 Linting, and Supply-Chain Gates (`srx-verify`, `srx-lint`)

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Normative (Pre-Code Freeze)
* **Standard:** ASD-STE100 Issue 9
* **Toolchain:** Rust Edition `2024`, Cargo resolver `3`, stable `1.100.x`, rolling MSRV `1.92.0+`
* **Owned Crates:** `srx-verify`, `srx-lint`, and supply-chain CI gates
* **Frozen ADRs:** [ADR Index](../adr/README.md) | [ADR-0003: Search](../adr/0003-search.md) | [ADR-0004: Buffer](../adr/0004-buffer.md) | [ADR-0007: Sandbox](../adr/0007-sandbox.md)
* **Cross-References:** [Protocol Spec](./proto.md) | [Kernel Spec](./kernel.md) | [Workspace Rules](../AGENTS.md) | [Concept Brief](../design/sharbh.md) | [Landscape Matrix](../design/landscape.md) | [Verification Feature](../features/verification.md) | [Security Feature](../features/security.md) | [Defaults Feature](../features/defaults.md) | [Harper Core](../dossiers/harper-core/README.md) | [ASD-STE100 Linters](../dossiers/asd-ste100-linters/README.md) | [ast-grep-core](../dossiers/ast-grep-core/README.md) | [bolero/turmoil](../dossiers/bolero-turmoil/README.md) | [Tear](../dossiers/tear/README.md) | [Miri](../dossiers/miri/README.md) | [Z3](../dossiers/z3-smt-solver/README.md) | [Kani](../dossiers/kani/README.md) | [Verus](../dossiers/verus/README.md) | [Lean 4](../dossiers/lean-4/README.md) | [Visa VVAH](../dossiers/visa-vvah/README.md) | [Strix](../dossiers/strix/README.md) | [sigstore](../dossiers/sigstore/README.md) | [ADEMark](../dossiers/ademark/README.md) | [ADE-bench](../dossiers/ade-bench/README.md) | [adebench](../dossiers/adebench-memory/README.md) | [Verification Research](../research/verification.md) | [Fuzzing Research](../research/fuzzing.md)
* **Planned, not in `Cargo.lock`:** `ast-grep-core`, `async-nats`, `cedar-policy-symcc`, `harper-core`, `k8s-openapi`, `kube`, `loqui-g2p`, `ort`, `sqlite-vec`.
* **Excluded, not in `Cargo.lock`:** `sherpa-onnx`.

This document specifies `srx-verify`, `srx-lint`, and supply-chain CI gates for Sharbh. All core code stays clean-room `Apache-2.0` under [AGENTS.md](../AGENTS.md). Sharbh copies zero source code, prompts, templates, or schemas from incompatible, source-available, copyleft, or proprietary repositories (including omo).

---

## 1. Architecture and Boundaries

### 1.1 Crate Ownership and Runtime Footprint

`srx-verify` runs as a lazy, disposable worker process supervised by `srxd`. It stays under `40 MB` idle RSS and exits when idle leases expire. `srx-verify` never links into `srxd`, so `srxd` stays under `50 MB` idle RSS.

`srx-lint` compiles as a pure-Rust library crate and CLI subcommand. Both `srx-verify` (`VerifyLane::Lane0` checks) and `srx-editor` (inline diagnostics) link `srx-lint` directly. `srx-lint` runs first-party rules. `harper-core` (`Apache-2.0`) behind an internal trait is planned.

Supply-chain CI gates run as automated workspace checks outside `srxd`. They enforce Cargo allowlists, non-Cargo SBOM records, external binary manifests, and attestation verification.

Core crates (`srx-verify`, `srx-lint`, `srxd`) exclude `kube`, `k8s-openapi`, `async-nats`, and `spiffe`. Heavy `VerifyLane::Lane2` jobs burst to remote hosts through optional `srx-cluster` only.

### 1.2 Three Risk-Tiered Verification Lanes

`srx-verify` splits checks into three cached `VerifyLane` stages (distinct from `SandboxTier` 1/2/3). This split pairs fast edit loops with deep formal proofs and dynamic security tests.

```mermaid
flowchart LR
    Edit["Worktree Diff"] --> Cache{"Cache Hit?"}
    Cache -->|"Yes"| Env["VerificationEnvelope"]
    Cache -->|"No"| Liveness["two-halves Self-Test"]
    Liveness -->|"Pass"| L0["Lane 0 (under 200 ms): cargo check, ast-grep-core, srx-lint"]
    Liveness -->|"Inert"| Block["Emit DetectorInert (BLOCK)"]
    L0 -->|"Pass"| L1["Lane 1 (Seconds): proptest, bolero, turmoil, tear, Miri, cvc5, Kani"]
    L1 -->|"Pass"| L2["Lane 2 (Async): Verus, Lean 4, VVAH, Strix, cargo-fuzz"]
    L2 --> Oracle["srx-oracle Holdout Barrier"]
    Oracle --> Env
    Env --> Outbox["srxd Outbox to srx-audit.db"]
```

| `VerifyLane` | Budget | Mode | Tools and Linkage | Verdict Class |
| :--- | :--- | :--- | :--- | :--- |
| `Lane0` | `<200 ms` | Sync per edit | `cargo check --message-format=json`, `ast-grep-core` (`0.51.x`, `MIT`), `srx-lint` (planned `harper-core`, `Apache-2.0`), targeted `cargo-nextest` (`Interop`), applicable `Rattle` (`Interop`) | `Foundation` / `Supersede` / `Interop` |
| `Lane1` | Seconds | Sync pre-Refinery | `proptest` (`1.12.0`), `bolero` (`0.13.x`), `turmoil`, `tear` (`tear-pbt`), `Miri` (`Interop` CLI), `srx-verify` SMT-LIB2 emission (planned `cedar-policy-symcc` `0.8.0+`) + external `cvc5` (`BSD-3-Clause`, `Interop` CLI), `Kani` (optional user `Interop` CLI) | `Foundation` / `Interop` |
| `Lane2` | Minutes+ | Async merge or `srx-cluster` burst | `Verus` (`Interop` CLI), `Lean 4` / `Pantograph` (`Interop` LSP/REPL), `VVAH` (`Interop` CLI), `Strix` (`Interop` CLI), `cargo-fuzz` (`Foundation` dev) | `Foundation` / `Interop` |

The lane scheduler follows these rules:

1. `VerifyLane::Lane0` runs on every agent edit before review. `srx-verify` caches deterministic `Verified`, `Violated`, `CounterexampleFound`, and non-transient `Unknown` results by `(tree_hash, tool_version, rule_pack_hash, lane_config_hash)`. It excludes transient `Unknown` statuses from permanent `verify_cache`.
2. `VerifyLane::Lane1` runs before Refinery enqueue. `proptest` checks pure data invariants. `turmoil` checks Tokio TCP and filesystem faults (with trait-wrapped UDS shims). `tear` checks SSE/provider model sequences and emits compact `tpbt1_` or `tpbt2_` replay tokens.
3. `Miri` runs out-of-process via `cargo +nightly miri` on `unsafe` leaf crates only. It executes Stacked Borrows as the default check and records `-Zmiri-tree-borrows` as advisory output.
4. `srx-verify` `cedar_smt` emits SMT-LIB2 and runs inside `VerifyLane::Lane1`. `cedar-policy-symcc 0.8.0+` is planned. The solver is external **`cvc5` (`1.3.1+`, `BSD-3-Clause`, `Interop`)**, not `z3`. Any optional `Z3` check runs out-of-process behind a feature flag. Offline profiles forbid `gh-release`.
5. `Kani` runs as a user-installed external CLI only. Sharbh never links `bolero-kani` or redistributes `BSD-4-Clause` `CBMC`.
6. `VerifyLane::Lane2` runs asynchronously under Resource Lease Broker budgets. `Verus` checks synchronous Rust leaf crates in isolated `rust-toolchain.toml` directories (compare VeruSteer [`2610.29755v1`](https://arxiv.org/abs/2610.29755v1)). `Lean 4` and `Pantograph` run out-of-process over stdio/LSP pipes. Model-checker tests adopt hardened cross-checks (compare [`2612.06013v1`](https://arxiv.org/abs/2612.06013v1)).
7. `VVAH` runs with `--stop-after s9` or `--mode report-only` inside a sandbox. `Strix` runs inside a `SandboxTier 1` microVM or `SandboxTier 2` namespace sandbox with `AirgapLocal` egress.

### 1.3 Epistemic Subordination, `EvidenceTier`, and `AssuranceRank`

Sharbh separates deterministic verification (`Bucket::Deterministic`, or `Bucket D`) from probabilistic LLM checks (`Bucket::NonDeterministic`, or `Bucket N`). These clean-room concepts derive from first-principles verification architecture.

```mermaid
flowchart TD
    D["Bucket D: Deterministic AST, Compiler, Crypto, Replay, SMT"] --> Lattice["AssuranceRank 0..5 and EvidenceTier 0..4"]
    N["Bucket N: Probabilistic LLM Review (CaMeL Isolated)"] --> Cap["Cap: EvidenceTier::Heuristic and AssuranceRank::UnverifiedCandidate"]
    Cap --> Lattice
    Lattice --> Sub{"Bucket D Failure Present?"}
    Sub -->|"Yes"| Hold["Force BLOCK or HOLD (Bucket N Cannot Clear)"]
    Sub -->|"No"| Disp["Compute Disposition: Block, Hold, ShipEligible, Ship"]
```

* **`Bucket D` (`Bucket::Deterministic`):** Compiler diagnostics, `ast-grep-core` rules, `srx-lint`, `proptest`, DST replay, `Miri`, `cvc5`, `Kani`, `Verus`, `Lean 4`, crypto checks, and `srx-oracle` replay.
* **`Bucket N` (`Bucket::NonDeterministic`):** LLM code review, cold-context EGM Goldfish audits, and speculative triage. `Bucket N` executes under CaMeL control/data isolation with zero shell or write access.
* **Subordination rule:** `Bucket N` may raise a `Hold` candidate or propose a deterministic check. `Bucket N` cannot override a `Bucket D` failure, discharge a formal obligation, raise `EvidenceTier` above `Heuristic`, or emit `Ship`.

`EvidenceTier` (from `srx-proto`) defines ascending evidence strength from `0` (weakest) to `4` (strongest): `Unverified = 0`, `Heuristic = 1`, `DynamicTest = 2`, `BoundedProof = 3`, `FormalProof = 4`.

`AssuranceRank` (from `srx-proto`) defines finding severity and assurance rank from `0` (strongest) to `5` (weakest):

| Rank | Variant | Bucket | Blocking Eligible | Allowed Disposition Impact |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `VerifiedExploit` | `Bucket D` | Yes | May force `Block` |
| `1` | `DeterministicProof` | `Bucket D` | Yes | May force `Block` or discharge obligations |
| `2` | `UnverifiedCandidate` | `Bucket D` or `Bucket N` | No | Capped at `Hold` |
| `3` | `CoverageGap` | `Bucket D` | No | Capped at `Hold` |
| `4` | `ScopedExecutedClean` | `Bucket D` | No | Supports `ShipEligible` inside tested scope only |
| `5` | `ExperimentalPrototype` | `Bucket N` or `Bucket D` | No | Quarantined; barred from mutating verdicts or ledgers |

`Disposition` forms a closed lattice: `Block (0) < Hold (1) < ShipEligible (2) < Ship (3)`. Any aggregate combines multiple envelopes with `min()`.

Verify evidence alone stops at `ShipEligible`. Only `srx_policy::ship::seal` returns `Ship`, and it also needs a `srx-oracle` receipt for the same tree. See [assurance.md](../design/assurance.md).

`srx-verify run` reports `complete`. It is `true` only when the run scanned every file except Git metadata. The default run takes a small file set. `--full` takes files up to the custody limits.

`VerifyReport` embeds the canonical `srx_proto::VerificationEnvelope` and records `FailureAttribution` separately from pass/fail counts. This design prevents conflation of broken tests, spec bugs, or sandbox faults with genuine task difficulty.

### 1.4 Defect Promotion, Honesty Register, and Liveness

Three self-audit mechanisms protect verification soundness over time (first-principles verification soundness controls):

1. **`two-halves` liveness self-tests:** Before a deterministic detector inspects any target, it executes two controls. First, a clean-twin fixture must pass with zero findings. Second, a planted-positive fixture must emit its exact rule code. Any detector that fails either control emits `STANDALONE_INSTRUMENT_INERT` (mapped to `UnknownReason::DetectorInert`) and returns `Disposition::Block`.
2. **Defect-to-rule promotion:** `srx-verify` tracks repeated rejection signatures inside `srx-kernel.db` (`rule_rejection_counts`). When the same rejection signature occurs `3` times (default threshold), `srx-verify` emits a rule candidate scaffold. Every promoted rule ships with one paired planted-positive fixture and one clean-twin fixture.
3. **`DEFERRED.md` honesty register:** Every prose requirement without executable code enforcement appears as one row in `DEFERRED.md`. CI enforces a shrink-only ratchet on the open-entry count. When prose and code diverge, the stricter rule governs until code and docs match.

### 1.5 Supply-Chain Gates and External Benchmarks

Per [Landscape Matrix Section 17.2](../design/landscape.md), `cargo-deny` alone cannot inspect non-Cargo artifacts. CI executes three separate supply-chain gates plus attestation verification and external benchmarks.

```mermaid
flowchart LR
    Src["Workspace Commit"] --> G1["Gate 1: cargo-deny Allowlist"]
    Src --> G2["Gate 2: cargo-about + Non-Cargo SBOM"]
    Src --> G3["Gate 3: External Binary + Weight Manifest"]
    G1 --> Att["sigstore Offline Bundle + SSHSIG DSSE"]
    G2 --> Att
    G3 --> Att
    Att --> Bench["External CI Hooks: ADEMark, ADE-bench, adebench"]
```

* **Gate 1 (`cargo-deny`):** Audits `Cargo.lock` against the 8-license allowlist. Fails on denied licenses, duplicate unsafe crates, `openssl-sys`, or `bolero-kani`.
* **Gate 2 (`cargo-about` + Non-Cargo SBOM):** Emits `NOTICE` files and a CycloneDX `1.6` SBOM for C, C++, Zig, and prebuilt artifacts. Audits `sherpa-onnx` archives for zero `GPL-3.0` `espeak-ng` symbols.
* **Gate 3 (External Binary and Weight Manifest):** Verifies release archives contain zero copyleft, source-available, EULA, or proprietary binaries and zero copyrighted ASD dictionary files. Records external model weight licenses (`CC-BY-4.0` Parakeet, `Apache-2.0` Kokoro, `MIT` Silero).
* **Attestation Verification:** Uses `sigstore` (`sigstore-rs`) offline `.sigstore.json` bundles and byte-exact `DSSE` envelopes signed via `SSHSIG` (`ssh-keygen -Y`).
* **Benchmark Hooks:** Invokes `ADEMark`, `ADE-bench`, and `adebench` out-of-process as `Interop` CI jobs. Evaluators emit `EvidenceTier::DynamicTest` envelopes, and `cargo xtask bench hooks` records `Blocked_MissingPrereq` when optional external suites are absent ([ADR-0023](../adr/0023-benchmarks.md), [design/benchmarks.md](../design/benchmarks.md)).

---

## 2. Normative Rust Traits and Data Types

All normative traits and data types compile with Rust Edition `2024`, Cargo resolver `3`, and rolling MSRV `1.92.0+`. Core modules in `srx-verify` and `srx-lint` declare `#![forbid(unsafe_code)]`.

### 2.1 `srx-verify` Core Types and Traits

`srx-verify` imports all canonical lattice, envelope, offset, and ID types from `srx-proto` (see [Protocol Spec](./proto.md)). No local duplicate enums or `usize` offsets cross crate boundaries.

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use srx_proto::{
    AssuranceRank, Bucket, ByteOffset, ByteSpan, ChangeId, ContentDigest, Disposition,
    EvidenceTier, Oid, Sha384Digest, UnknownReason, Verdict, VerificationEnvelope,
    VerificationStatus, VerifyLane,
};
use std::collections::BTreeMap;
use thiserror::Error;

/// Failure cause tag for eval scoring and defect attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FailureAttribution {
    CodeDefect,
    SpecDefect,
    OracleDefect,
    SandboxFault,
    ToolchainFault,
    PolicyDenied,
    NotApplicable,
}

/// Deterministic content-addressed cache key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheKey {
    pub tree_sha384: Sha384Digest,
    pub tool_id: String,
    pub tool_version: String,
    pub rule_pack_sha256: [u8; 32],
    pub lane_config_sha256: [u8; 32],
}

/// Structured finding attached to a VerifyReport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationFinding {
    pub rule_id: String,
    pub bucket: Bucket,
    pub evidence_tier: EvidenceTier,
    pub assurance_rank: AssuranceRank,
    pub attribution: FailureAttribution,
    pub path: String,
    pub span: ByteSpan,
    pub message: String,
    pub replay_token: Option<String>,
}

/// Extended srx-verify report wrapping the canonical srx_proto::VerificationEnvelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyReport {
    pub envelope: VerificationEnvelope,
    pub lane: VerifyLane,
    pub assurance_rank: AssuranceRank,
    pub disposition: Disposition,
    pub attribution: FailureAttribution,
    pub cache_key: CacheKey,
    pub recorded_ns: i64,
    pub replay_tokens: Vec<String>,
    pub findings: Vec<VerificationFinding>,
    pub metadata: BTreeMap<String, String>,
}

/// Result of a two-halves liveness self-test on one detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LivenessReport {
    pub detector_id: String,
    pub clean_twin_passed: bool,
    pub planted_positive_caught: bool,
    pub matched_rule_id: Option<String>,
    pub inert_code: Option<String>,
}

/// Request sent to a VerifierBackend implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub lane: VerifyLane,
    pub worktree_root: String,
    pub changed_paths: Vec<String>,
    pub eval_utc: String,
    pub timeout_ms: u64,
    pub rlimit: Option<u64>,
}

/// Common trait behind every Foundation and Interop verifier backend.
pub trait VerifierBackend: Send + Sync {
    fn tool_id(&self) -> &str;
    fn tool_version(&self) -> &str;
    fn lane(&self) -> VerifyLane;
    fn bucket(&self) -> Bucket;
    fn run_liveness(&self) -> Result<LivenessReport, VerifyError>;
    fn execute(&self, req: &VerifyRequest) -> Result<VerifyReport, VerifyError>;
}

/// Wrapper trait isolating ast-grep-core 0.51.x from callers.
pub trait StructuralRuleEngine: Send + Sync {
    fn engine_version(&self) -> &str;
    fn scan_file(
        &self,
        lang: &str,
        rel_path: &str,
        content: &[u8],
        rule_pack_sha256: [u8; 32],
    ) -> Result<Vec<VerificationFinding>, VerifyError>;
}

#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum VerifyError {
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("sandbox violation: {0}")]
    SandboxViolation(String),
    #[error("detector failed liveness self-test: {0}")]
    InertDetector(String),
    #[error("verification timed out after {0} ms")]
    Timeout(u64),
    #[error("io failure: {0}")]
    Io(String),
    #[error("invalid verification input: {0}")]
    InvalidInput(String),
}
```

Reconciliation note with [Verification Feature](../features/verification.md):

| `features/verification.md` Label | Normative `VerificationStatus` Mapping |
| :--- | :--- |
| `Pass` | `Verified` (or `BoundedVerified { unwind_asserted: true }` when loop unwind holds) |
| `Fail` | `Violated` (or `CounterexampleFound` with concrete witness) |
| `Unknown` | `Unknown { reason: UnknownReason::SolverInconclusive }` |
| `Timeout` | `TimedOut` (maps to `Verdict::Unknown { reason: UnknownReason::TimedOut }`) |
| `ResourceExhausted` | `Unknown { reason: UnknownReason::ResourceExhausted }` |
| `Cancelled` | `Unknown { reason: UnknownReason::Cancelled }` |
| `Skipped` | `Unknown { reason: UnknownReason::Skipped }` |
| `NotApplicable` | `Unsupported { reason }` (or `Unknown { reason: UnknownReason::NotApplicable }`) |
| `STANDALONE_INSTRUMENT_INERT` | `Unknown { reason: UnknownReason::DetectorInert }` |

### 2.2 `srx-lint` Types and Traits

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use srx_proto::{ByteOffset, ByteSpan};
use std::collections::BTreeSet;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LintSeverity {
    Error,
    Warning,
    Note,
}

/// Parsed .srx/ste-glossary.toml project dictionary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteGlossary {
    pub schema_version: u32,
    pub technical_names: BTreeSet<String>,
    pub technical_verbs: BTreeSet<String>,
    pub banned_terms: BTreeSet<String>,
    pub preferred_replacements: Vec<TermReplacement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermReplacement {
    pub forbidden: String,
    pub replacement: String,
}

/// User-supplied runtime ASD dictionary policy (never bundled in repo or crates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalDictPolicy {
    pub dict_path: Option<PathBuf>,
    pub expected_sha256: Option<[u8; 32]>,
    pub source_origin: DictSourceOrigin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DictSourceOrigin {
    None,
    UserGlobalConfig,
    CliFlag,
}

/// Single ASD-STE100 diagnostic emitted with exact byte offsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteDiagnostic {
    pub rule_id: String,
    pub severity: LintSeverity,
    pub rel_path: String,
    pub start: ByteOffset,
    pub end: ByteOffset,
    pub excerpt: String,
    pub message: String,
    pub suggestion: Option<String>,
}

/// Trait wrapping Apache-2.0 harper-core behind srx-lint.
pub trait HarperBackend: Send + Sync {
    fn harper_version(&self) -> &str;
    fn check_prose(
        &self,
        rel_path: &str,
        prose: &str,
        glossary: &SteGlossary,
    ) -> Result<Vec<SteDiagnostic>, LintError>;
}

/// Public srx-lint entry point shared by srx-verify and srx-editor.
pub trait SteLinter: Send + Sync {
    fn lint_document(
        &self,
        rel_path: &str,
        content: &str,
        glossary: &SteGlossary,
        ext_dict: &ExternalDictPolicy,
    ) -> Result<Vec<SteDiagnostic>, LintError>;
}

#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LintError {
    #[error("untrusted dictionary path rejected: {0}")]
    UntrustedDictPath(String),
    #[error("dictionary SHA-256 digest mismatch")]
    DictDigestMismatch,
    #[error("glossary parse failure: {0}")]
    GlossaryParseError(String),
    #[error("harper-core engine failure: {0}")]
    EngineFailure(String),
}
```

### 2.3 Supply-Chain, Fixture, and Honesty Register Traits

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Offline-capable artifact signing and verification boundary.
pub trait ArtifactSigner: Send + Sync {
    fn verify_sigstore_offline(
        &self,
        artifact_digest_sha256: [u8; 32],
        bundle_bytes: &[u8],
        trust_root: &TrustRoot,
        eval_utc: &str,
    ) -> Result<AttestationRecord, SupplyChainError>;

    fn verify_dsse_sshsig(
        &self,
        exact_payload_bytes: &[u8],
        dsse_bytes: &[u8],
        allowed_signers: &[u8],
        expected_namespace: &str,
        eval_utc: &str,
    ) -> Result<AttestationRecord, SupplyChainError>;
}

/// Anti-rollback TrustRoot enforcing monotonic version and SoD quorum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRoot {
    pub version: u64,
    pub not_before_ns: i64,
    pub expires_ns: i64,
    pub quorum_m: u16,
    pub signers: Vec<TrustRootSigner>,
    pub revoked_key_ids: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRootSigner {
    pub key_id: String,
    pub principal_nfc: String,
    pub public_key_bytes: Vec<u8>,
}

/// Verified immutable record mirrored into srx-audit.db.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationRecord {
    pub artifact_sha256: [u8; 32],
    pub predicate_type: String,
    pub signer_identity: String,
    pub trust_root_version: u64,
    pub verified_ns: i64,
    pub eval_utc: String,
    pub offline_verified: bool,
}

/// Paired fixture contract for defect-to-rule promotion and liveness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixturePair {
    pub rule_id: String,
    pub planted_positive_path: String,
    pub clean_twin_path: String,
    pub expected_code: String,
}

/// Single open row in DEFERRED.md honesty register.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeferredEntry {
    pub id: String,
    pub spec_ref: String,
    pub enforced_by: Option<String>,
    pub rationale: String,
}

/// Non-Cargo SBOM inventory record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NonCargoComponent {
    pub name: String,
    pub version: String,
    pub spdx_license: String,
    pub artifact_sha256: [u8; 32],
    pub origin: String,
    pub forbidden_symbols_checked: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SupplyChainError {
    #[error("trust root rollback detected: seen {seen}, got {got}")]
    RollbackDetected { seen: u64, got: u64 },
    #[error("trust root expired: {0}")]
    ExpiredTrustRoot(String),
    #[error("separation-of-duties violation: {0}")]
    SodViolation(String),
    #[error("revoked signer key: {0}")]
    RevokedSigner(String),
    #[error("network access forbidden in Airgap-Local mode")]
    NetworkForbiddenInAirgap,
    #[error("signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("replay nonce detected: {0}")]
    ReplayDetected(String),
    #[error("forbidden license detected: {0}")]
    ForbiddenLicense(String),
}
```

### 2.4 Diff Scope, Assertion Balance, Mutation, and Migration Contracts

These additive contracts cover task diff ceilings (`W-04`), assertion-balance checks (`W-05`), optional mutation tests (`W-06`), and migration safety (`W-10`).

```rust
use srx_proto::{
    AssuranceRank, ChangeId, ContentDigest, Disposition, IdempotencyKey, Oid,
    VerificationEnvelope, VerificationStatus, VerifyLane,
};

/// Hard diff-scope ceiling evaluated before PR draft (`W-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffScopeCeiling {
    pub max_files: u32,
    pub max_changed_lines: u32,
    pub forbidden_globs: Vec<String>,
    pub protected_paths: Vec<String>,
}

/// Outcome of DiffScopeCeiling evaluation on one task diff (`W-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffScopeVerdict {
    pub status: VerificationStatus,
    pub disposition: Disposition,
    pub changed_files: u32,
    pub changed_lines: u32,
    pub matched_forbidden: Vec<String>,
    pub matched_protected: Vec<String>,
    pub evaluated_ns: i64,
}

/// AST assertion-balance gate backed by an ast-grep-core rule pack (`W-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionBalanceGate {
    pub rule_pack_sha256: [u8; 32],
    pub blocked_patterns: Vec<String>,
    pub enforce_per_file_floor: bool,
}

/// Per-file assertion delta across base and candidate AST trees (`W-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileAssertionDelta {
    pub rel_path: String,
    pub before_assertions: u32,
    pub after_assertions: u32,
    pub blocked_hits: Vec<String>,
}

/// Summary of an optional mutation-testing pass in VerifyLane::Lane2 (`W-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationReport {
    pub change_id: ChangeId,
    pub tree_oid: Oid,
    pub total_mutants: u32,
    pub killed_mutants: u32,
    pub survived_mutants: u32,
    pub survived_ids: Vec<String>,
    pub assurance_rank: AssuranceRank,
    pub recorded_ns: i64,
}

/// Optional mutation-testing hook executed in VerifyLane::Lane2 (`W-06`).
pub trait MutationRunner: Send + Sync {
    fn lane(&self) -> VerifyLane {
        VerifyLane::Lane2
    }

    fn run_mutations(
        &self,
        req: &VerifyRequest,
        target_paths: &[String],
    ) -> Result<MutationReport, VerifyError>;
}

/// Expand-contract database migration check run before approval (`W-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationCheck {
    pub idempotency_key: IdempotencyKey,
    pub change_id: ChangeId,
    pub base_digest: ContentDigest,
    pub candidate_digest: ContentDigest,
    pub migration_paths: Vec<String>,
    pub allow_destructive_drop: bool,
}

/// Replay verdict from ephemeral DbBranchProvider clones (`W-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationCheckResult {
    pub forward_ok: bool,
    pub backward_compat_ok: bool,
    pub destructive_drops_found: Vec<String>,
    pub envelope: VerificationEnvelope,
    pub disposition: Disposition,
    pub checked_ns: i64,
}
```

Normative rules for Section 2.4:

* **Diff-scope ceiling (`W-04`):** `srx-verify` checks `DiffScopeCeiling` before PR draft creation. If `changed_files > max_files`, `changed_lines > max_changed_lines`, or a path matches `forbidden_globs` or `protected_paths`, return `VerificationStatus::Violated` and `Disposition::Block`.
* **Assertion-balance gate (`W-05`):** `AssertionBalanceGate` runs an `ast-grep-core` rule pack inside `VerifyLane::Lane0`. It blocks `.skip`, `#[ignore]`, `xfail`, bare `except: pass`, widened timeouts, and `sys.exit(0)`. It also blocks any per-file net assertion drop so trivial tests in other files cannot hide deleted assertions. Violations emit `VerificationStatus::Violated` and `Disposition::Block`.
* **Mutation-testing hook (`W-06`):** `MutationRunner` runs optional mutation tests in `VerifyLane::Lane2` against changed product code. It checks whether agent-written tests fail on planted faults. When one or more mutants survive, record `AssuranceRank::UnverifiedCandidate` and cap disposition at `Disposition::Hold`.
* **Expand-contract migration check (`W-10`):** `MigrationCheck` executes forward and backward-compatible migration checks on ephemeral `DbBranchProvider` clones before approval. It blocks destructive unguarded schema drops with `VerificationStatus::Violated` and `Disposition::Block`.

---

## 3. Wire, Storage, and Configuration Contracts

### 3.1 IPC and Cache Key Contract

`srx-verify` communicates with `srxd` over an anonymous `socketpair` FD on the `worker` plane (no on-disk `worker.sock`). `srxd` passes the worker capability token through that inherited FD only. Payloads over `64 KiB` (such as SARIF `2.1.0` reports or SBOM documents) transfer via `memfd_create` (`F_SEAL_SHRINK | F_SEAL_GROW`) or `shm_open` plus immediate `shm_unlink` with `SCM_RIGHTS`.

Cache key computation uses canonical length-prefixed SHA-256 over the `SHA-384` tree custody digest:

```text
key = SHA-256(concat(
  "srx.verify.cache/v1\0",
  len32be(tree_sha384), tree_sha384,
  len32be(tool_id), tool_id,
  len32be(tool_version), tool_version,
  len32be(rule_pack_sha256), rule_pack_sha256,
  len32be(lane_config_sha256), lane_config_sha256
))
```

Cache rules:

* Store `Verified`, `Violated`, `CounterexampleFound`, and non-transient `Unknown` envelopes (such as `SolverInconclusive` and `DetectorInert`) in `verify_cache`.
* Exclude transient `Unknown` statuses (`TimedOut`, `ResourceExhausted`, `Cancelled`, `AvailabilityHold`, `InternalError`), `VerificationStatus::TimedOut`, and `VerificationStatus::Error` from permanent `verify_cache`.
* Key hits by exact `key` digest; any rule-pack or tool version bump invalidates stale entries.
* Treat `eval_utc` as an explicit input parameter for deterministic verifiers and CLI display; store UTC timestamps in SQLite and structs as `*_ns: i64`.

### 3.2 Audit Ledger, Mutable Kernel State, and Cache Schema

`srx-verify` never opens `srx-oracle.db` and never writes `srx-audit.db` directly. It submits `VerifyReport` records to `srxd`, which commits them through the transactional outbox inside `srx-kernel.db`. The single `srxd` audit-writer task appends mirrored rows to `srx-audit.db`.

All SQLite timestamps use `*_ns INTEGER NOT NULL` UTC nanoseconds.

```sql
-- Rebuildable local cache owned by srx-verify (separate from srx-audit.db).
CREATE TABLE IF NOT EXISTS verify_cache (
  cache_key_sha256 BLOB PRIMARY KEY CHECK (length(cache_key_sha256) = 32),
  tool_id          TEXT NOT NULL,
  tool_version     TEXT NOT NULL,
  lane             TEXT NOT NULL CHECK (lane IN ('lane0', 'lane1', 'lane2')),
  status_tag       TEXT NOT NULL CHECK (status_tag NOT IN ('timed_out', 'error')),
  envelope_json    TEXT NOT NULL,
  created_ns       INTEGER NOT NULL,
  last_hit_ns      INTEGER NOT NULL
) STRICT;

-- Mutable rejection counter table owned by srx-kernel.db (NOT srx-audit.db).
CREATE TABLE IF NOT EXISTS rule_rejection_counts (
  signature_sha256 BLOB PRIMARY KEY CHECK (length(signature_sha256) = 32),
  rule_hint        TEXT NOT NULL,
  occurrence_count INTEGER NOT NULL CHECK (occurrence_count >= 1),
  promoted_rule_id TEXT,
  last_seen_ns     INTEGER NOT NULL
) STRICT;
```

Referencing contract for `verify_receipts` inside `srx-audit.db` (DDL owned by [Kernel Spec](./kernel.md)):

* `srx-audit.db` stores append-only `verify_receipts` rows written solely by the `srxd` audit-writer task.
* Core columns: `seq`, `envelope_id`, `change_id`, `lane`, `bucket`, `evidence_tier`, `assurance_rank`, `disposition`, `status_tag`, and `verdict`.
* Integrity columns: `attribution`, `read_only_ok`, `pre_tree_sha384` (48 B), `post_tree_sha384` (48 B), `created_ns`, `prev_row_hash` (32 B), and `row_hash` (32 B).
* `BEFORE UPDATE` and `BEFORE DELETE` triggers abort every mutation.
* `row_hash` equals `SHA-256(concat(prev_row_hash, JCS(row_without_row_hash)))`. Startup checks verify chain continuity from genesis row `seq = 1`.

### 3.3 STE-100 Glossary and Runtime Dictionary Contract

`srx-lint` loads project terms from `.srx/ste-glossary.toml`:

```toml
schema_version = 1

technical_names = [
  "VerificationEnvelope",
  "EvidenceTier",
  "AssuranceRank",
  "AgentPolicyGate",
  "HolisticCheckpoint",
  "TrustRoot",
]

technical_verbs = [
  "checkpoint",
  "quarantine",
  "canonicalize",
]

banned_terms = [
  "legacy_term_alpha",
  "legacy_term_beta",
]

[[preferred_replacements]]
forbidden = "legacy_term_alpha"
replacement = "approved_term"
```

External ASD dictionary policy:

* Accept `--asd-dict-path <PATH>` or user-global config key `lint.asd_dict_path` only.
* Ignore any `lint.asd_dict_path` entry inside repository `.srx/config.toml` (fail closed).
* Open the dictionary file with `O_RDONLY | O_NOFOLLOW` and verify `S_ISREG` before read.
* When the user supplies `expected_sha256`, abort with `LintError::DictDigestMismatch` on mismatch.
* Ship zero copyrighted ASD-STE100 Issue 9 text or official dictionary files inside Git, crates, or release archives. ASD holds copyright and EU Trademark `017966390`.

### 3.4 Supply-Chain CI Gate Contracts

#### Gate 1: `deny.toml` Allowlist

Allow only these SPDX identifiers in `Cargo.lock`:

* `MIT`
* `Apache-2.0`
* `BSD-2-Clause`
* `BSD-3-Clause`
* `ISC`
* `Unlicense`
* `CC0-1.0`
* `Apache-2.0 WITH LLVM-exception`
* `Unicode-3.0` (crate-scoped `[[licenses.exceptions]]` for transitive data-table crates only, with `NOTICE` attribution; never global `allow`, never first-party code)
* `ring` (`[[licenses.clarify]]` + crate-scoped `[[licenses.exceptions]]` for `MIT AND ISC AND OpenSSL`; never globally allow `OpenSSL`)
* `CDLA-Permissive-2.0` (crate-scoped exception strictly when `webpki-roots >= 0.26.11` arrives transitively via `iroh` or `rustls-platform-verifier`)

Ban these licenses: `GPL-*`, `LGPL-*`, `AGPL-*`, `MPL-*`, `EPL-*`, `BSD-4-Clause`, `SUL-1.0`, `FSL-*`, `BSL-*`, `ELv2`, `Commons Clause`, `Semgrep Rules License v1.0`, and `BlueOak-1.0.0`. Also ban these crates in default builds: `openssl-sys`, `native-tls`, `aws-lc-rs`, `aws-lc-sys`, `audio_thread_priority`, `espeak-rs`, `espeak-ng-sys`, and `openmls`. Forbid `bolero-kani` in workspace feature checks. Forbid `z3-sys/gh-release` in offline build profiles.

Audit mixed-license crates per sub-crate: `sigstore-rs` carries `Apache-2.0`, `BSD-3-Clause` (`sigstore-sign`), and `MIT`.

#### Gate 2: `cargo-about` and Non-Cargo SBOM

CI generates Apache-2.0 `NOTICE` bundles via `cargo-about`. It also emits a CycloneDX `1.6` JSON SBOM for non-Cargo components:

| Component | Artifact Type | Audit Check |
| :--- | :--- | :--- |
| `tree-sitter-*` | C grammars | Per-grammar SPDX check in SBOM |
| `sqlite-vec` | C extension | Version stamp + SPDX check |
| `libsqlite3-sys` | Bundled SQLite C | Public domain / `MIT` wrapper check |
| `ring` | C / asm under `rustls` | Crate-scoped `[[licenses.clarify]]`; default TLS crypto provider; ban `openssl-sys` and `aws-lc-rs` |
| `libduckdb-sys` | DuckDB C++ | Cut from default workspace; opt-in external `duckdb` CLI (`Interop`) only |
| `whisper.cpp` / GGML | C++ static lib | `Unlicense` / `MIT` attribution check |
| `srx-icons` + web assets | Packed IR & SVGs | `MIT` license tag + `AccessKit` label + SRI digest in SBOM |
| `rustls-platform-verifier` AAR | Android Java/Kotlin | Vendored AAR digest + ProGuard keep rule in SBOM |
| `libghostty-vt` | Zig `0.17+` + C ABI | Deferred optional; audit bundled `simdutf`, Highway, Wuffs |
| `webrtc-sys-build` | `libwebrtc` + BoringSSL | Isolated `srx-av-livekit` binary (`v0.4.0`); `LK_CUSTOM_WEBRTC` with `proprietary_codecs=false` (zero static `LGPL-2.1` FFmpeg) |
| `loqui-g2p` + symbol scan | Pure Rust G2P | Replaces `espeak-ng` and default `sherpa-onnx`; `nm`/`otool`/`readelf` scan checks zero `espeak-ng` linkage |
| `onnxruntime` | Prebuilt / linked lib | Planned single `ort = "=2.0.0-rc.15"` workspace pin (`srx-onnx`) |
| `cvc5` | External SMT solver | `BSD-3-Clause` `Interop` binary invoked by `cedar-policy-symcc` inside `srx-verify` |

#### Gate 3: External Binary, Weight, and Attestation Policy

Release archives never bundle external copyleft, source-available, EULA, or proprietary binaries. Excluded tools include `git`, `bwrap`, `semgrep`, `shannon`, `cbmc`, `espeak-ng`, `codeql`, `atlas`, and `unsloth_cli`. They also include `vvaharness`, `strix`, `lean`, `verus`, `kani`, `dafny`, `cosign`, `nats-server`, `agentgateway`, `cargo-nextest`, and `cargo-mutants` (`MIT`, nightly `CiTier 2` `VerifyLane::Lane2` mutation runner). `srx doctor` discovers user-installed `Interop` binaries at runtime. Optional `Apache-2.0` `sccache` acts as a user-installed `Interop` build cache that `srx-flow doctor` discovers at runtime and release archives exclude.

External model weight manifests track `CC-BY-4.0` (Parakeet), `Apache-2.0` (Kokoro/Mellum), and `MIT` (Silero/GLM-5) with attribution. Restricted `LiveKit` turn-detection weights stay excluded from standalone Rust builds.

Attestation rules:

* Verify `.sigstore.json` bundles offline against pinned local trust roots inside `Airgap-Local`. Online Fulcio/Rekor/TUF lookups require explicit opt-in outside `Airgap-Local`.
* Verify `DSSE` envelopes over exact transmitted bytes. Never re-serialize parsed JSON before signature verification.
* Invoke pinned `/usr/bin/ssh-keygen -Y verify` with `shell=False`, scrubbed environment, explicit `-n <namespace>`, and a single-use replay store outside the target workspace.
* Load verified `.wasm` and `SKILL.md` bundles directly from immutable CAS file descriptors (`O_RDONLY | O_NOFOLLOW`).

#### Gate 4: Cross-OS Reproducible-Build Signature-Strip Diff Contract (`srx-xtask`)

This section defines the contract for `cargo xtask release verify-repro --left <path> --right <path> [--json]` (`crates/srx-xtask/src/repro.rs`, zero external crates). See [design/enterprise.md](../design/enterprise.md) for release policy context.

**Build determinism baseline:**

* Pin the Rust toolchain in `rust-toolchain.toml` and require `cargo build --locked`.
* Set `SOURCE_DATE_EPOCH` to the Unix timestamp of the tagged release commit.
* Pass `--remap-path-prefix` flags to scrub workspace and Cargo home paths from binaries.
* Forbid unstable `-Z` compiler flags on default public release tags.

**Per-OS signature-strip normalization before byte diff:**

* **Linux (`ELF`):** Store release signatures in detached `.sigstore.json` and `.minisig` or SSH bundles. Compare stripped `ELF` binaries directly with zero header edits.
* **macOS (`Mach-O`):** Parse the `Mach-O` header and load commands in pure Rust. Remove `LC_CODE_SIGNATURE` and its `__LINKEDIT` signature blob. Update `ncmds`, `sizeofcmds`, and `__LINKEDIT` `filesize` and `vmsize`, then compare bytes. Reject binaries with extra unsigned trailing bytes outside `LC_CODE_SIGNATURE`.
* **Windows (`PE/COFF`):** Parse the `PE32+` optional header in pure Rust. Zero `IMAGE_DIRECTORY_ENTRY_SECURITY` (`DataDirectory[4]`) offset and size, remove the Authenticode certificate table tail, recompute the optional header checksum, and compare bytes. Reject extra trailing bytes outside the certificate table.

**Exemption for `ADD-FIPS` (`OQ-B2`):**

* Separately attested `ADD-FIPS` binaries (`Tantrh/sharbh-enterprise`) verify against their own FIPS tag and manifest. They stay exempt from byte-identical diff against the default `ring` or `libcrux` public tag.

**Fail-closed exit contract:**

* Return a non-zero exit code on malformed headers, residual trailing bytes, or post-strip `SHA-256` mismatch.
* Emit a deterministic JSON summary with pre-strip digest, post-strip digest, and stripped byte range.

### 3.5 External Benchmark CI Hooks

CI runs three external evaluation suites out-of-process as `Interop` jobs:

| Suite | Repo and License | Scope | Scoring Rule | CI Output |
| :--- | :--- | :--- | :--- | :--- |
| `ADEMark` | `zqkra/ademark` (`Apache-2.0` code, `CC-BY-4.0` data) | Cold start, idle RAM, typing lag, hello tax, 30 s network-cut recovery vs Bare CLI | Numeric regression gate on macOS and Linux | `VerificationEnvelope` (`VerifyLane::Lane2`, `Bucket D`, `EvidenceTier::DynamicTest`); never use ADEMark name as Sharbh branding |
| `ADE-bench` | `dbt-labs/ade-bench` (`Apache-2.0`) | Domain B `dbt` + `DuckDB` / `Snowflake` tickets | Deterministic `dbt test` pass/fail (`Bucket D`) | `VerificationEnvelope` (`VerifyLane::Lane2`, `Bucket D`, `EvidenceTier::DynamicTest`); short-lived proxy creds only |
| `adebench` | `adecubed/adebench` (`MIT`) | SQLite memory recall (`55` pts: `Door 25`, `Updates 10`, `Time 10`, `Abstention 10`) | Deterministic token match (`Bucket D`, zero LLM judge) | `VerificationEnvelope` (`VerifyLane::Lane1`/`Lane2`, `Bucket D`, `EvidenceTier::DynamicTest`) |

Empirical external suites emit `EvidenceTier::DynamicTest`. `MiriBoundary` (`V-TEST-10`) retains `EvidenceTier::BoundedProof`. `.github/workflows/bench-interop.yml` builds `--release` binaries and prohibits synthetic sample stubs or clamped timings. `cargo xtask bench hooks` decouples local live probe status from external runner presence (`interop_status = "Blocked_MissingPrereq"` when external binaries are absent) and fails closed when `--require-interop` is passed.

### 3.6 `DEFERRED.md` Honesty Register and Fixture Layout

`DEFERRED.md` tracks every prose requirement that lacks live executable enforcement with four columns:

| ID | Spec Ref | Enforced By | Rationale |
| :--- | :--- | :--- | :--- |
| `DEF-001` | `specs/<name>.md` | `<test or check path>` | `<reason while open>` |

CI computes the open-row count (rows with empty `Enforced By`) and compares it to the baseline stored at the prior commit on `main`. Any increase fails CI unless an explicit ADR records the addition.

Paired fixtures live under `tests/fixtures/<rule_id>/`:

* `positive.<ext>`: minimal planted defect that must emit `expected_code`.
* `clean.<ext>`: nearest honest twin that must emit zero findings for `expected_code`.
* `meta.toml`: declares `rule_id`, `expected_code`, `lane`, and `attribution`.

---

## 4. Security, Privacy, and Failure Invariants

Every invariant below is mandatory and fail-closed.

* **`V-INV-01` (Epistemic Subordination):** `Bucket N` outputs cannot clear `Bucket D` failures, raise `EvidenceTier` above `EvidenceTier::Heuristic`, raise `AssuranceRank` above `AssuranceRank::UnverifiedCandidate`, or emit `Ship`.
* **`V-INV-02` (No Silent Pass):** `Unknown`, `TimedOut`, `Unsupported`, `Error`, and `BoundedVerified { unwind_asserted: false }` never map to `Verdict::Pass`. Schedulers never auto-retry on an unchanged `CacheKey`.
* **`V-INV-03` (Bounded Model Honesty):** `Kani` or bounded checks without `unwind_asserted == true` emit `BoundedVerified { unwind_asserted: false }` (mapped to `Verdict::Unknown { reason: UnknownReason::SolverInconclusive }`) and cannot satisfy unbounded proof obligations.
* **`V-INV-04` (Two-Halves Liveness):** Every deterministic detector runs its paired clean-twin and planted-positive controls before target inspection. Inert detectors emit `STANDALONE_INSTRUMENT_INERT` (`UnknownReason::DetectorInert`) and return `Disposition::Block`.
* **`V-INV-05` (Read-Only Scan Integrity):** Every scanner computes `pre_tree_sha384` and `post_tree_sha384` (`Sha384Digest`, 48 bytes) alongside OS read-only mounts. Any mismatch sets `read_only_verified = false`, records `UnknownReason::TreeMutated`, and quarantines the run.
* **`V-INV-06` (VVAH Safe Invocation):** `srx-verify` always passes `--stop-after s9` or `--mode report-only` to `vvaharness`. Live HTTP exploit probes in `S6` stay off without explicit `Cedar` approval.
* **`V-INV-07` (Strix Sandbox Boundary):** `Strix` runs inside a `SandboxTier 1` microVM or `SandboxTier 2` namespace sandbox with Landlock. It enforces `Airgap-Local` egress and zero host credentials or sockets.
* **`V-INV-08` (Oracle Isolation):** `srx-verify` holds zero file descriptors, mount paths, or SQLite handles to `srx-oracle.db`. It receives only typed `AuditorView` verdicts.
* **`V-INV-09` (STE-100 IP Boundary):** Zero copyrighted ASD-STE100 Issue 9 text or official dictionary files enter Git, crates, containers, or release archives. Runtime dictionary paths accept user-global config or CLI flags only.
* **`V-INV-10` (Untrusted Rule-Pack Guard):** `srx-verify` pins repo or skill `ast-grep-core` rules by SHA-256. Each rule runs with `stopBy` bounds and regex timeouts, with zero shell or remote fetch.
* **`V-INV-11` (SMT Solver Offline and Fail-Closed):** Offline builds forbid `gh-release` solver downloads. Primary `cvc5` (`cedar-policy-symcc`) and optional out-of-process `Z3` queries set an explicit timeout or `rlimit`. Solver `unknown` fails closed (`Disposition::Block`) for `Cedar` safety checks. `srx-verify::cedar_smt` exposes `OrgOverlayProofOutcome`, `verify_org_forbid_overlay_smt`, and `verify_org_mdm_v2_overlay_formal` to check `2-of-3` `OrgMdmEnvelopeV2` forbid overlays composed over baseline policies (`H1` `srx-control` CI mode).
* **`V-INV-12` (CBMC / `espeak-ng` License Wall):** CI blocks `bolero-kani` from Cargo graphs and blocks `espeak-ng` symbols from `sherpa-onnx` archives.
* **`V-INV-13` (Proof-Loop Anti-Cheat):** `Lean 4` runs reject any proof term with `sorry`, custom `axiom`, or `admit`. `Verus` runs execute inside isolated pinned `rust-toolchain.toml` directories with explicit `--rlimit`.
* **`V-INV-14` (Offline Sigstore and Anti-TOCTOU):** In `Airgap-Local`, `sigstore` performs zero outbound HTTPS calls. Verified `.wasm` and `SKILL.md` artifacts execute from immutable CAS file descriptors only.
* **`V-INV-15` (Byte-Exact DSSE and TrustRoot):** `DSSE` checks hash exact received bytes via pinned `/usr/bin/ssh-keygen -Y` with `shell=False` and scrubbed env. `TrustRoot` rejects version rollbacks, expired `eval_utc` windows, revoked keys, and Unicode-duplicate SoD signers.
* **`V-INV-16` (Attribution Integrity):** `VerifyReport` records `FailureAttribution` separately from task difficulty. `srx-audit.db` triggers reject every `UPDATE` and `DELETE` on `verify_receipts`.
* **`V-INV-17` (Diff-Scope Ceiling):** `DiffScopeCeiling` runs before PR draft creation. Breaches of `max_files`, `max_changed_lines`, `forbidden_globs`, or `protected_paths` emit `VerificationStatus::Violated` and `Disposition::Block`.
* **`V-INV-18` (Assertion-Balance Anti-Cheat):** `AssertionBalanceGate` rejects `.skip`, `#[ignore]`, `xfail`, bare `except: pass`, widened timeouts, `sys.exit(0)`, and per-file net assertion drops inside `VerifyLane::Lane0`.
* **`V-INV-19` (Mutation Survival Cap):** Nightly external `cargo-mutants` (`MIT`, Gate 3) executes in `VerifyLane::Lane2` and feeds `srx-verify lane2 --cargo-mutants-json`, recording every surviving mutant as `AssuranceRank::UnverifiedCandidate` (proposed [ADR-0028](../adr/0028-testing.md) supersedes `DeterministicMutationRunner`).
* **`V-INV-20` (Expand-Contract Migration Safety):** `MigrationCheck` runs forward and backward-compatible checks on ephemeral `DbBranchProvider` clones and blocks destructive unguarded schema drops.
* **`V-INV-21` (Tautology Guard, Bug Refutation, `DESIGN.md` Gate, and Portable Proof Bundle):** `AssertionBalanceGate` blocks tautological assertions (`assert!(true)`, `x == x`) and flags unapproved test-only diffs. Bug-fix tasks run a `Bucket D` Red-to-Green check (`Fail(base_oid) && Pass(candidate_oid)`). `VerifyLane::Lane0` validates `DESIGN.md` token adherence and WCAG `>= 4.5:1` contrast without an LLM. `srx audit export --change-id <id>` (`--format dsse-bundle`) emits an offline-verifiable `in-toto` v1 + `DSSE`/`SSHSIG` bundle with zero raw prompts (`INV-GUI-09`). The bundle records `policy_bundle_sha256`, `org_mdm_sha256`, and `advisory_db_sha256` (sourced from the live daemon when `--via-daemon` is set). `srx audit verify-bundle --json` outputs those verified digests. Opt-in (`default = false`), `K-INV-12`-scrubbed boundary replay tapes (`<= 256 MiB` LRU) enable `$0` offline replay (`V-VER-REPLAY-01`).

---

### Candidate evidence

P1 requirements for [apply and publication](../plan/tasks/t-ade-candidate.md).

* Build the selected result against the current destination per root. Show excluded dependencies. Bind review marks to content.
* Each receipt must identify the root, destination base, candidate digest, check inputs, command, environment, policy revision and result.
* Record failed and unknown checks separately. Neither state permits integration. Require all mandatory checks and a human decision for the exact result.
* A subset, rebase, synthesis or composition creates a new candidate. Invalidate prior approval and rerun checks.
* Compare the destination and candidate again at publication. Use a conditional update. On mismatch, stop and show the revised diff.
* Show publication order across roots. Commit each outcome before the next root. Stop on failure and retain remaining candidates.
* On retry, skip confirmed publications. Reconcile uncertain effects through the [kernel](./kernel.md#task-commit-and-recovery). Do not promise atomic publication across remotes.

For [P2](../plan/tasks/t-ade-parallel.md), serialize integration and check the combined tree even if each child passes.
For [P4](../plan/tasks/t-ade-comparison.md), freeze the goal, base, attachment bytes, tool versions, limits and checks.
Exclude secrets. Flag live inputs as non-reproducible. Invalidate comparisons on drift. A judge cannot override the check result.


## 5. Verification and Fault-Injection Matrix

| ID | Target | Fault Injection or Test Scenario | Expected Outcome | `AssuranceRank` | `VerifyLane` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `V-TEST-01` | `srx-verify` | Inject `Bucket N` pass over a `Bucket D` `ast-grep-core` failure | Aggregate stays `Disposition::Block`; `Bucket N` cannot clear failure | `DeterministicProof` | `Lane0` |
| `V-TEST-02` | `srx-verify` | Disable one planted-positive match inside a detector | Emits `STANDALONE_INSTRUMENT_INERT` (`UnknownReason::DetectorInert`) and returns `Disposition::Block` | `DeterministicProof` | `Lane0` |
| `V-TEST-03` | `srx-verify` | Run `Lane0` loop on 50 changed files (`cargo check`, `ast-grep-core`, `srx-lint`) | Median latency `<200 ms` with warm cache; idle RSS `<40 MB` | `ScopedExecutedClean` | `Lane0` |
| `V-TEST-04` | `srx-lint` | Feed prose with a contraction, a banned filler verb, a progressive tense, and a 30-word sentence | Reports exact `ByteOffset` (`u64`) spans for all four violations | `DeterministicProof` | `Lane0` |
| `V-TEST-05` | `srx-lint` | Repo `.srx/config.toml` sets `lint.asd_dict_path = "/tmp/evil"` | Ignored fail-closed; emits `UntrustedDictPath` audit event | `DeterministicProof` | `Lane0` |
| `V-TEST-06` | `srx-lint` | Point `--asd-dict-path` at a symlink with wrong SHA-256 | Rejected via `O_NOFOLLOW` or `DictDigestMismatch` | `DeterministicProof` | `Lane0` |
| `V-TEST-07` | `ast-grep-core` | Supply malicious regex rule with unbounded backtracking | Timeout triggers within budget; zero process hang | `DeterministicProof` | `Lane0` |
| `V-TEST-08` | `srx-verify` | Cache hit with identical `tree_sha384` after `rule_pack_sha256` bump | Cache misses and re-runs detector | `DeterministicProof` | `Lane0` |
| `V-TEST-09` | `tear` / `turmoil` | Drop SSE chunks, reorder deltas, and cancel mid-stream | Fails with deterministic `tpbt1_`/`tpbt2_` token; replays identically | `DeterministicProof` | `Lane1` |
| `V-TEST-10` | `Miri` | Plant aliasing bug inside `unsafe` leaf crate | Caught by Stacked Borrows (`cargo +nightly miri`); reports `Violated` | `DeterministicProof` | `Lane1` |
| `V-TEST-11` | `cvc5` / SMT | Feed non-linear query that exceeds timeout or `rlimit` | Returns `Unknown { reason: UnknownReason::SolverInconclusive }`; `Cedar` fails closed with `Disposition::Block` | `DeterministicProof` | `Lane1` |
| `V-TEST-12` | `Kani` | Run harness with `--default-unwind 4` and unwinding checks off | Status records `BoundedVerified { bound: 4, unwind_asserted: false }`; `to_verdict()` returns `Verdict::Unknown { reason: UnknownReason::SolverInconclusive }` | `DeterministicProof` | `Lane1` |
| `V-TEST-13` | `Verus` | Trigger quantifier loop hitting `--rlimit` | Emits `TimedOut` or `Unknown { reason: UnknownReason::SolverInconclusive }`; returns `Disposition::Hold`; never emits `Verified` | `DeterministicProof` | `Lane2` |
| `V-TEST-14` | `Lean 4` | Submit theorem containing `sorry`, custom `axiom`, or `admit` | Kernel check rejects proof; emits `VerificationStatus::Violated`, `Verdict::Fail`, and `Disposition::Block` | `DeterministicProof` | `Lane2` |
| `V-TEST-15` | `VVAH` | Wrapper mock attempts in-place file write inside worktree | `post_tree_sha384 != pre_tree_sha384`; sets `read_only_verified = false`, `UnknownReason::TreeMutated`, and `Disposition::Block` | `VerifiedExploit` | `Lane2` |
| `V-TEST-16` | `Strix` | Exploit probe tries `169.254.169.254` and host socket access | Blocked by `Airgap-Local` egress and OS sandbox | `VerifiedExploit` | `Lane2` |
| `V-TEST-17` | `srx-verify` | Trigger 3 identical rejection signatures | Emits promoted rule scaffold + paired positive/clean fixtures; updates `srx-kernel.db` `rule_rejection_counts` | `DeterministicProof` | `Lane1` |
| `V-TEST-18` | `DEFERRED.md` | PR adds 1 unenforced row with no ADR exception | CI shrink-only ratchet fails build | `DeterministicProof` | `CI` |
| `V-TEST-19` | `cargo-deny` | Add `BlueOak-1.0.0`, `BSD-4-Clause`, `openssl-sys`, or `bolero-kani` | Gate 1 fails CI | `DeterministicProof` | `CI` |
| `V-TEST-20` | Non-Cargo SBOM | Link archive containing `espeak-ng` symbol into `sherpa-onnx` | Gate 2 symbol audit fails CI | `DeterministicProof` | `CI` |
| `V-TEST-21` | `sigstore` | Run offline verification inside `Airgap-Local` with stale/valid bundle | Zero outbound HTTPS packets; valid bundle passes, tampered fails | `DeterministicProof` | `CI` |
| `V-TEST-22` | `DSSE` / `SSHSIG` | Whitespace-mutate JSON bytes after signing, or replay nonce | Signature fails byte-exact check; replay store rejects duplicate | `VerifiedExploit` | `CI` |
| `V-TEST-23` | `TrustRoot` | Submit lower `version`, expired `eval_utc`, or NFD/NFC duplicate signer | Returns `RollbackDetected`, `ExpiredTrustRoot`, or `SodViolation` | `VerifiedExploit` | `CI` |
| `V-TEST-24` | `srx-audit.db` | Attempt `UPDATE` and `DELETE` on `verify_receipts` | SQLite triggers abort both statements; chain hash verifies under `SHA-256(concat(prev_row_hash, JCS(row_without_row_hash)))` | `DeterministicProof` | `Lane1` |
| `V-TEST-25` | `srx-verify` | Attempt to open `srx-oracle.db` from `srx-verify` sandbox | Fails with `EACCES` or `ENOENT` | `VerifiedExploit` | `Lane1` |
| `V-TEST-26` | Benchmarks | Execute `ADEMark`, `ADE-bench`, and `adebench` CI hooks | All three emit `Bucket D` `VerificationEnvelope` records at `EvidenceTier::DynamicTest`; `cargo xtask bench hooks` reports `Blocked_MissingPrereq` when optional external suites are absent (`--require-interop` fails closed) | `ScopedExecutedClean` | `CI` |
| `V-TEST-27` | `DiffScopeCeiling` | Exceed `max_files`, `max_changed_lines`, or touch `forbidden_globs` / `protected_paths` before PR draft (`W-04`) | Returns `VerificationStatus::Violated` and `Disposition::Block` | `DeterministicProof` | `Lane0` |
| `V-TEST-28` | `AssertionBalanceGate` | Inject `.skip`, `#[ignore]`, `xfail`, bare `except: pass`, widened timeout, `sys.exit(0)`, or delete 1 assertion in file A while adding 2 in file B (`W-05`) | `ast-grep-core` rule pack and per-file delta reject all cheats with `VerificationStatus::Violated` and `Disposition::Block` | `DeterministicProof` | `Lane0` |
| `V-TEST-29` | `MutationRunner` | Plant 1 fault in changed product code that agent tests miss (`W-06`) | Reports `survived_mutants >= 1` and records `AssuranceRank::UnverifiedCandidate` | `UnverifiedCandidate` | `Lane2` |
| `V-TEST-30` | `MigrationCheck` | Submit destructive unguarded `DROP TABLE` and backward-incompatible column rename (`W-10`) | Ephemeral `DbBranchProvider` clone replay fails with `VerificationStatus::Violated` and `Disposition::Block` | `DeterministicProof` | `Lane1` |
| `V-TEST-31` | Package confinement | Install typosquatted/unpinned package with `build.rs` egress and CDN `302` redirect | `AgentPolicyGate` blocks pre-install and build hop; `srx.policy_applied = true` logged; 3-line `PackageBlockReport` emitted | `DeterministicProof` | `Lane1` |
| `V-TEST-32` | Package canary | Disable egress (`AirgapLocal`) and run offline loopback package canary | Detects bad twin and passes clean twin (`two-halves`) with zero network calls | `DeterministicProof` | `Lane1` |
| `V-TEST-33` | `ScaReachabilityCheck` | Query missing `scip_edges`, evicted LSP, and macro/FFI call sites | Emits `DynamicUnknown` (`IncompleteCallGraph`), never `ProvenUnreachable` or `Verified` | `DeterministicProof` | `Lane1` |
| `V-TEST-34` | `srx-advisory.db` | Bump `advisory_db_sha256` on same `tree_sha384`; exceed `max_staleness_ns` | Advisory cache misses and re-scans; stale DB emits `Unknown { StaleAdvisoryDb }` (`Hold`) | `DeterministicProof` | `Lane1` |
| `V-TEST-35` | `NewCodeQualityGate` | Run `rustfmt` and rebase across `ai_blame_spans`; corrupt `base_oid` | AI-authored hunks keep assurance tags; missing `base_oid` fails closed with `Unknown` | `DeterministicProof` | `Lane1` |
| `V-TEST-36` | `SuppressionEvent` | Seed expired waiver and agent-authored suppression | Expired waiver stops suppressing; `Cedar` denies agent self-suppression | `DeterministicProof` | `Lane1` |
| `V-TEST-37` | `SARIF` + `W-11` | Feed oversized/malformed `SARIF`; send duplicate valid `SARIF` and `IncidentAlert` | Malformed rejected; `partialFingerprints` deduplicate; webhook stays `UntrustedExternal` | `DeterministicProof` | `Lane1` |
| `V-TEST-38` | Shared secret matcher | Scan planted secret and ReDoS input in `srx-sandbox`, `srx-index`, and `srx-verify` | Match parity equals `100%`; raw secret text redacted (`K-INV-12`); ReDoS aborts in `Lane0` | `DeterministicProof` | `Lane0` |
| `V-TEST-39` | `ADR-0017` air-gap suite | Run `airgap_cedar`, `airgap_ledger`, `depot_streaming`, `airgap_cli`, `<= 16 MiB` streaming RAM cap check, and `cargo tree -p srxd -e features` | All suites pass; streaming IO stays bounded (`64 KiB` buffers); `srxd` links zero `depot`, `pqc-compsig`, or `CoreBluetooth` code | `DeterministicProof` | `Lane1` |
| `V-TEST-40` | `ADR-0018` proximity suite | Run `proximity_cedar`, `proximity_dtn`, `proximity_audit`, `proximity_cli`, check `deny.toml` bans, check `srxd`/`srx`/`srx-ui` feature trees, and confirm `SRX_MOBILE_ABI_VERSION == 1` | All suites pass; `btleplug`/`bluer`/`libdbus-sys` stay banned; `srx-mobile` keeps `8` exported symbols untouched | `DeterministicProof` | `Lane1` |
| `V-TEST-41` | Offline 4-layer proof ([proof.md](../design/proof.md)) | Run `srx verify drill --keep-evidence ./proof` (`cargo xtask bench proof`) and verify `./proof/audit.dsse.json` with `srx audit verify-bundle --verifying-key-hex <pk>` | `sharbh.attack-proof/v1` reports `passed == true`, `canary_leaked_bytes == 0`, `A1a`–`A4` `"pass"`, honest OS `egress_enforcement`, and `pinned_key_verified == true` | `DeterministicProof` | `Lane1` |
| `V-TEST-42` | `ADR-0026` / `ADR-0028` Trika TDD and `gpui-headless` isolation | Run `cargo test -p srx-ui --features gpui-headless --test gpui_headless_e2e`, `cargo xtask gui wall`, and (Phase 2) `cargo xtask tdd verify-range --base <sha>` | All `gpui_headless_e2e` tests pass; `gui wall` rejects `test-support`, `postage`, and `futures-concurrency` in `gpui-native`; `tests/*.rs` replay enforces `merge_base + ΔT` failure and zero assertion drops | `DeterministicProof` | `Lane1` |
| `V-VER-REPLAY-01` | Offline replay tape | Record 3-turn run with planted canary; replay under `AirgapLocal` | Reproduces tree OIDs and exit codes in `<500 ms`; `0` live upstream calls; `0` canary matches | `DeterministicProof` | `Lane1` |

### 5.2 AppSec, Quality, and `SARIF 2.1.0` Contracts (`/egm-brainstorm`)

* **Scope and compatibility:** Freeze `VerifyLane::{Lane0, Lane1, Lane2}` discriminants (`0, 1, 2`). Express `0-Sync` vs `0-Async` inside `RpcEnvelope.ext_bytes` TLV entries with a `CRITICAL` bit (`0x01`). Zero breaking DDL edits hit the `7` `srx-audit.db` tables; new receipts append to `audit_events.payload_jcs`.
* **Advisory store:** Store `rustsec` (`default-features = false`, zero `git2`/`openssl-sys`) and minimal OSV 1.x `serde` records in separate read-only `srx-advisory.db` (mixed `CC0-1.0` + `CC-BY-4.0` attribution in `NOTICE`). Split static AST cache keys from advisory cache keys.
* **`SARIF 2.1.0` subset:** Parse ~6 core fields (`ruleId`, `level`, `message.text`, `artifactLocation.uri`, `region`, `partialFingerprints`) with `O_NOFOLLOW` worktree checks and `FindingLocation::{ByteSpan, LineRange, FileOnly, ArtifactComponent}`. Cap unsigned external reports at `AssuranceRank::UnverifiedCandidate`.
* **`srx doctor --airgap --sarif` rules ([ADR-0017](../adr/0017-airgap.md)):** Emits `SRX-AIRGAP-NET-ROUTE`, `SRX-AIRGAP-SANDBOX-TIER`, `SRX-AIRGAP-AMBIENT-EGRESS`, `SRX-AIRGAP-RADIO-ACTIVE`, and `SRX-AIRGAP-RADIO-PARTIAL`. `--advisory` downgrades `SRX-AIRGAP-SANDBOX-TIER` from `error` (`exit 10`) to `warning`.
* **Suppressed debt and waivers:** Exempt `tests/fixtures/*/meta.toml` `positive.*` scopes from secret/IaC blocks. Treat repo `inSource` ignores (`// NOSONAR`, `# checkov:skip`, `.gitleaks.toml` `[allowlist]`) as `TrustRank::RepoUnverified`. Require human-signed, expiring `SuppressionEvent` rows. Warn on `SHA-1`-only commit allowlists inside `SHA-256` repos.

### 5.1 Exit Criteria

* `srx-verify` stays under `40 MB` idle RSS and completes warm `VerifyLane::Lane0` checks in `<200 ms`.
* `srx-lint` passes paired planted-positive and clean-twin fixtures for every ASD-STE100 rule with zero bundled ASD dictionary files.
* All three supply-chain gates (`cargo-deny`, `cargo-about` + non-Cargo SBOM, external binary/weight manifest) pass on `main`.
* `verify_receipts` hash chain passes integrity checks after fault-injection runs.
* `V-TEST-01` through `V-TEST-42` and `V-VER-REPLAY-01` pass with zero unattributed failures.

### 5.3 Adversarial Test Template and `CiTier 1` Diagnostic Codes (`ADR-0028`)

Every `Tier 1` change in `sharbh`, `prangri`, and `shulni` covers the relevant rows below in `tests/*.rs` (or `shulni` `sn_diff.rs` / `prangri` `hittest_and_overlay.rs`).
`.agents/doors/fix.md` and `.agents/doors/ship.md` link to this section rather than duplicating checklists.

* **Bounds and truncation:** Test `0`, `max - 1`, `max`, and `max + 1` bytes; verify fail-closed errors instead of silent truncation (`srx_sys::read_regular_file_capped`).
* **Symlink and TOCTOU races:** Test symlink target swaps, FIFO non-blocking opens, and `(dev, ino)` mismatches before read.
* **File permissions:** Verify private files enforce `0600` mode and reject `0644` or group/world-readable modes.
* **Text and locale edge cases:** Cover RTL, CJK, combining marks, and IME preedit sequences where text or layout changes.
* **Concurrency and cleanup:** Test parallel access, lock contention, cancellation, and process-group or temp-directory cleanup on drop.
* **Property seeds:** Save failing `proptest` seeds and keep deterministic counterexamples under `20` lines.

| Diagnostic Code | Exit | Meaning |
| :--- | :--- | :--- |
| `[T1:CLIPPY]` | `2` | Workspace `clippy.toml` or `.srx/clippy-std/clippy.toml` banned API violation. |
| `[T1:TDD]` | `2` | Red-First replay failed (`merge_base + ΔT` passed), assertion dropped, or tautology detected. |
| `[T1:TDD-INFRA]` | `3` | Infrastructure fault during replay (OOM `137`, timeout, apply conflict, or offline cache miss). |
| `[T1:TRUST]` | `4` | Change touches `.cargo/config.toml`, `build.rs`, `[dev-dependencies]`, `crates/srx-xtask/`, or `crates/srx-verify/`. |
| `[T1:SHULNI]` | `2` | Differential mismatch between `shulni` SSA IR and strict ISO C11 output in `sn_diff.rs`. |

---

## Research Evidence Base

| Paper | Relation | Domain | Normative Grounding in This Spec |
| :--- | :--- | :--- | :--- |
| [`2303.05491v2`](https://arxiv.org/abs/2303.05491v2) | `adopt` | [verification](../research/verification.md) | Verus linear ghost types ground Rust formal verification lanes. |
| [`10.1145/3735592`](https://doi.org/10.1145/3735592) | `adopt` | [verification](../research/verification.md) | Tree Borrows guides `Miri` aliasing checks across unsafe Rust boundaries. |
| [`10.1145/3371109`](https://doi.org/10.1145/3371109) | `adopt` | [verification](../research/verification.md) | Stacked Borrows anchors Rust memory-model undefined-behavior detection. |
| [`10.1007/978-3-030-99524-9_24`](https://doi.org/10.1007/978-3-030-99524-9_24) | `adopt` | [verification](../research/verification.md) | `cvc5` provides dual-solver SMT verification behind `srx-verify`. |
| [`2612.15912v1`](https://arxiv.org/abs/2612.15912v1) | `threat` | [verification](../research/verification.md) | FerroLens motivates checking unsafe Rust safety comments and soundness claims. |
| [`2612.06013v1`](https://arxiv.org/abs/2612.06013v1) | `threat` | [verification](../research/verification.md) | Model-checker testing warns against trusting single unvalidated proof tools. |
| [`10.1145/3548606.3560602`](https://doi.org/10.1145/3548606.3560602) | `adopt` | [fuzzing](../research/fuzzing.md) | `LibAFL` informs modular pure-Rust fuzzing lanes inside `srx-verify`. |
| [`10.1145/351240.351266`](https://doi.org/10.1145/351240.351266) | `adopt` | [fuzzing](../research/fuzzing.md) | QuickCheck grounds property-based testing and permanent counterexample seeds. |
| [`10.1145/3830454.3832663`](https://doi.org/10.1145/3830454.3832663) | `adopt` | [fuzzing](../research/fuzzing.md) | PBFuzz informs directed fuzzing for reproducible proof-of-vulnerability checks. |
| [`10.1109/sp54263.2024.00137`](https://doi.org/10.1109/sp54263.2024.00137) | `threat` | [fuzzing](../research/fuzzing.md) | Prudent fuzzing evaluation practices guard against noisy benchmark claims. |
| [`10.1145/3133956.3134020`](https://doi.org/10.1145/3133956.3134020) | `adopt` | [fuzzing](../research/fuzzing.md) | Directed greybox fuzzing focuses mutation budgets on changed call-graph targets. |
| [`10.1145/3243734.3243804`](https://doi.org/10.1145/3243734.3243804) | `counterpoint` | [fuzzing](../research/fuzzing.md) | Fuzzing evaluation pitfalls require multi-trial statistical reporting inside `srx-verify`. |
| [`2604.12232v1`](https://arxiv.org/abs/2604.12232v1) | `threat` | [fuzzing](../research/fuzzing.md) | Chat-template fuzzing exposes prompt-framing jailbreaks that require out-of-band policy gates. |
| [`2611.06358v2`](https://arxiv.org/abs/2611.06358v2) | `validate` | [fuzzing](../research/fuzzing.md) | Continuous fuzz-harness build repair informs automated harness health checks. |
| [`2612.05192v1`](https://arxiv.org/abs/2612.05192v1) | `validate` | [agents](../research/agents.md) | Runs diverse unit and property tests inside `VerifyLane 1` before `Refinery` handoff. |
| [`2610.41536v3`](https://arxiv.org/abs/2610.41536v3) | `baseline` | [verification](../research/verification.md) | Favors graph-dependency ranking over embedding similarity for spec proof retrieval. |
| [`2612.29125v1`](https://arxiv.org/abs/2612.29125v1) | `baseline` | [verification](../research/verification.md) | Requires equivalence checks or formal proofs on agent-generated performance code. |
| [`10.4204/eptcs.459.16`](https://doi.org/10.4204/eptcs.459.16) | `adopt` | [verification](../research/verification.md) | Keeps critical `srx` crates pure safe Rust for Aeneas, Kani, and Verus checks. |
| [`2612.03700v1`](https://arxiv.org/abs/2612.03700v1) | `validate` | [fuzzing](../research/fuzzing.md) | Derives static lint rules and review checklists from verified security fixes. |
| [`2612.18102v1`](https://arxiv.org/abs/2612.18102v1) | `baseline` | [fuzzing](../research/fuzzing.md) | Evaluates `VVAH` scanners on controllable synthetic faults with `two-halves` checks. |
| [`2612.28153v1`](https://arxiv.org/abs/2612.28153v1) | `baseline` | [fuzzing](../research/fuzzing.md) | Emits read-only scanner results as `SARIF` plus `VerificationEnvelope` records. |
| [`2612.25697v1`](https://arxiv.org/abs/2612.25697v1) | `threat` | [orchestration](../research/orchestration.md) | Demands deterministic `VerificationEnvelope` test evidence before merging security fixes. |
| [`10.1145/3832239`](https://doi.org/10.1145/3832239) | `adopt` | [verification](../research/verification.md) | KaPilot guides LLM-assisted Kani harness generation for audited unsafe leaf crates. |
| [`10.1145/3763174`](https://doi.org/10.1145/3763174) | `validate` | [verification](../research/verification.md) | AutoVerus backs deterministic Verus proof lanes for automated Rust proof synthesis. |
| [`10.1109/sp63933.2026.00060`](https://doi.org/10.1109/sp63933.2026.00060) | `validate` | [fuzzing](../research/fuzzing.md) | deepSURF supports fuzzing LLM-augmented harnesses over unsafe Rust parser crates. |
| [`2507.17093v1`](https://arxiv.org/abs/2507.17093v1) | `counterpoint` | [fuzzing](../research/fuzzing.md) | Unreliable reachability estimators bar stopping `VerifyLane 2` fuzz runs without fixed caps. |
| [`10.1145/3763181`](https://doi.org/10.1145/3763181) | `counterpoint` | [verification](../research/verification.md) | Proof maintenance costs keep formal verification in `VerifyLane 2` kernels while `Lane 0` stays fast. |
| [`10.1145/2976749.2978428`](https://doi.org/10.1145/2976749.2978428) | `adopt` | [fuzzing](../research/fuzzing.md) | AFLFast Markov-chain power schedules guide rare-path prioritization inside `VerifyLane 2` `LibAFL` runs. |
| [`2505.06177v2`](https://arxiv.org/abs/2505.06177v2) | `threat` | [fuzzing](../research/fuzzing.md) | Unmonitored fuzz harnesses lose coverage silently; track per-harness drift metrics inside `srx-verify`. |
| [`2610.12649v1`](https://arxiv.org/abs/2610.12649v1) | `threat` | [verification](../research/verification.md) | SMT solver instability stalls equivalent proofs; enforce query budgets and dual-solver fallback inside `srx-verify`. |
| [`2301.05060v1`](https://arxiv.org/abs/2301.05060v1) | `counterpoint` | [fuzzing](../research/fuzzing.md) | Coverage-guided fuzzers struggle with forked processes; pair `LibAFL` with multi-process DST in `srx-verify`. |
| [`2603.10558v1`](https://arxiv.org/abs/2603.10558v1) | `counterpoint` | [verification](../research/verification.md) | SAST false positives erode trust; rank warnings with interprocedural evidence instead of noisy blocking alerts. |
| [`2611.00287v1`](https://arxiv.org/abs/2611.00287v1) | `validate` | [verification](../research/verification.md) | VerusWeave validates scoped concurrent Verus proof repair with change-checker guards inside `srx-verify`. |
| [`2612.26650v1`](https://arxiv.org/abs/2612.26650v1) | `adopt` | [fuzzing](../research/fuzzing.md) | Hopper++ guides `srx-verify` hybrid library fuzzing with `LibAFL` uncovered-branch summaries. |
| [`2612.32969v1`](https://arxiv.org/abs/2612.32969v1) | `baseline` | [verification](../research/verification.md) | Gyres VeroFS sets a joint code-and-proof Rust baseline over two-stage `srx-verify` proof patching. |
| [`2612.27850v1`](https://arxiv.org/abs/2612.27850v1) | `threat` | [fuzzing](../research/fuzzing.md) | Fixed fuzz harnesses understate crash severity; treat every `srx-verify` memory-safety crash as high-severity. |
| [`2612.15219v1`](https://arxiv.org/abs/2612.15219v1) | `threat` | [verification](../research/verification.md) | Diffo shows separate Lean models drift from code; pair `srx-verify` models with differential Rust tests. |
| [`2611.22430v1`](https://arxiv.org/abs/2611.22430v1) | `counterpoint` | [fuzzing](../research/fuzzing.md) | Online adaptive fuzz policies trail uniform triage; default `srx-verify` fuzz campaigns to uniform budgets. |
| [`2612.16166v1`](https://arxiv.org/abs/2612.16166v1) | `counterpoint` | [verification](../research/verification.md) | Proof companions cost up to 4.5M tokens and miss runtime bugs; pair formal lanes with mutation tests. |
| [`10.1109/tse.2019.2941681`](https://doi.org/10.1109/tse.2019.2941681) | `adopt` | [fuzzing](../research/fuzzing.md) | AFLSmart structure-aware mutations raise branch coverage; apply grammar mutators to `srx-verify` parsers. |
| [`2612.19864v1`](https://arxiv.org/abs/2612.19864v1) | `validate` | [fuzzing](../research/fuzzing.md) | FIDAGENT validates target-code reachability checks for generated `srx-verify` fuzz harnesses beyond builds. |
| [`2611.25599v1`](https://arxiv.org/abs/2611.25599v1) | `validate` | [verification](../research/verification.md) | Tether validates stateful taint rules in `srx-verify` against syscall side effects from ephemeral sandboxes. |
| [`10.1145/3797066`](https://doi.org/10.1145/3797066) | `baseline` | [fuzzing](../research/fuzzing.md) | SnakeCharmer sets an automated harness baseline for type recovery and error filters in `srx-verify`. |
| [`10.52202/087202-0087`](https://doi.org/10.52202/087202-0087) | `baseline` | [verification](../research/verification.md) | VeriSoftBench sets a repository-scale Lean 4 baseline backed by `srx-index` dependency closures. |
| [`10.1145/3664603`](https://doi.org/10.1145/3664603) | `adopt` | [fuzzing](../research/fuzzing.md) | Graphuzz ranks `VerifyLane 2` `LibAFL` seed queues with control-flow and data-flow graph feedback. |
| [`10.1145/3779031.3779086`](https://doi.org/10.1145/3779031.3779086) | `adopt` | [verification](../research/verification.md) | Linear ghost ownership tokens (`PtrOwn<T>`) guide `srx-verify` checks on unsafe leaf Rust structs. |
| [`10.14722/ndss.2026.231777`](https://doi.org/10.14722/ndss.2026.231777) | `threat` | [fuzzing](../research/fuzzing.md) | MerCuriuzz finds 14 QUIC logic flaws missed by crash fuzzers; add stateful protocol oracles inside `srx-verify`. |
| [`10.1145/3832783.3837481`](https://doi.org/10.1145/3832783.3837481) | `threat` | [verification](../research/verification.md) | SafeDep finds sibling methods break unsafe Rust preconditions; audit full struct APIs inside `srx-verify`. |
| [`10.1145/3805043`](https://doi.org/10.1145/3805043) | `counterpoint` | [fuzzing](../research/fuzzing.md) | LLM test accuracy falls to 41.32% on uncontaminated ULT tasks; pair LLM tests with fuzzers and mutation checks. |
| [`10.1007/978-3-031-99984-0_5`](https://doi.org/10.1007/978-3-031-99984-0_5) | `counterpoint` | [verification](../research/verification.md) | Trivial edits trigger unstable SMT proofs; pin solver seeds and isolate unstable quantifiers inside `srx-verify`. |
| [`10.1109/ase63991.2025.00051`](https://doi.org/10.1109/ase63991.2025.00051) | `validate` | [fuzzing](../research/fuzzing.md) | RustAssure proves 69.9% symbolic equivalence across LLM-translated Rust; pair `srx-verify` fuzz lanes with symbolic checks. |
| [`10.1145/3776690`](https://doi.org/10.1145/3776690) | `validate` | [verification](../research/verification.md) | Miri executes above 70% of tests in over 100,000 Rust crates to catch unsafe UB; run Miri lanes in `srx-verify`. |
| [`10.1145/3689780`](https://doi.org/10.1145/3689780) | `baseline` | [fuzzing](../research/fuzzing.md) | Rustlantis sets an IR-level differential fuzz baseline (22 rustc bugs found) inside `srx-verify`. |
| [`10.1145/3832783.3834499`](https://doi.org/10.1145/3832783.3834499) | `baseline` | [verification](../research/verification.md) | Kani sets a MIR-to-CBMC model-checker baseline (>16,000 CI harnesses per change) inside `srx-verify`. |
| [`10.1109/sp63933.2026.00188`](https://doi.org/10.1109/sp63933.2026.00188) | `adopt` | [fuzzing](../research/fuzzing.md) | CAT runs signature-aware multi-object fuzz batches (66x throughput, 8 CVEs); apply to `TUF`/`DSSE` parsers in `srx-verify`. |
| [`10.1007/978-3-031-98685-7_18`](https://doi.org/10.1007/978-3-031-98685-7_18) | `adopt` | [verification](../research/verification.md) | Charon emits stable LLBC IR for Aeneas proofs, Eurydice, and taint checks inside `srx-verify`. |
| [`10.1145/3808212`](https://doi.org/10.1145/3808212) | `threat` | [fuzzing](../research/fuzzing.md) | Unguided fuzzers miss ASN.1 CRL bugs; pair RFC-grounded grammar tests with differential CRL checks in `srx-verify`. |
| [`10.1145/3832783.3837450`](https://doi.org/10.1145/3832783.3837450) | `threat` | [verification](../research/verification.md) | Unsafe Rust contracts expose unsoundness UB; schedule automated BMC harnesses over unsafe FFI boundaries in `srx-verify`. |
| [`10.3390/app16105160`](https://doi.org/10.3390/app16105160) | `counterpoint` | [fuzzing](../research/fuzzing.md) | LLM fuzz studies neglect triage and shared corpora; pair LLM seeds with deterministic crash triage in `srx-verify`. |
| [`10.1145/3808209`](https://doi.org/10.1145/3808209) | `counterpoint` | [verification](../research/verification.md) | LLMs show SAT bias and scale collapse on matched pairs; delegate proof checks to SMT solvers in `srx-verify`. |
| [`10.1145/3805773.3806004`](https://doi.org/10.1145/3805773.3806004) | `validate` | [fuzzing](../research/fuzzing.md) | LibAFL and AFL++ tie at 97% mean score versus 93% for AFL; validate Rust-native LibAFL inside `srx-verify`. |
| [`10.1145/3808164`](https://doi.org/10.1145/3808164) | `validate` | [verification](../research/verification.md) | AutoRocq pairs an LLM proof agent with Rocq checks; validate prover-gated patch loops in `srx-verify`. |
| [`10.1145/3732936`](https://doi.org/10.1145/3732936) | `baseline` | [fuzzing](../research/fuzzing.md) | Program and corpus traits shift fuzzer ranks; log benchmark covariates beside coverage in `srx-verify` reports. |
| [`10.1145/3832783.3834503`](https://doi.org/10.1145/3832783.3834503) | `baseline` | [verification](../research/verification.md) | KVerus uses cross-file dependency graphs and error loops for Rust proofs; index lemma edges in `srx-verify`. |
| [`10.1145/3774904.3792517`](https://doi.org/10.1145/3774904.3792517) | `threat` | [fuzzing](../research/fuzzing.md) | SPCA bypasses HTTP/2 firewalls via stream parser confusion; fuzz differential decoders across boundaries in `srx-verify`. |
| [`10.1145/3763075`](https://doi.org/10.1145/3763075) | `threat` | [verification](../research/verification.md) | SafeRace shows WGSL data races can drop IR bounds checks; verify race-free index slices in `srx-verify`. |
| [`10.1145/3719027.3765055`](https://doi.org/10.1145/3719027.3765055) | `counterpoint` | [fuzzing](../research/fuzzing.md) | Setup friction blocks fuzz adoption beyond raw engine gains; ship zero-config seeds and triage summaries in `srx-verify`. |
| [`10.1145/3759425.3763390`](https://doi.org/10.1145/3759425.3763390) | `counterpoint` | [verification](../research/verification.md) | Rapid LLM code drafts accumulate debt without proof checks; pair edits with cached checks in `srx-verify`. |
| [`10.1145/3830454.3832621`](https://doi.org/10.1145/3830454.3832621) | `adopt` | [fuzzing](../research/fuzzing.md) | RustGo prunes 78.49% of irrelevant paths (2.09x–5.08x faster); focus `srx-verify` fuzz budgets on unsafe targets. |
| [`10.1145/3729289`](https://doi.org/10.1145/3729289) | `adopt` | [verification](../research/verification.md) | Hybrid Gillian-Rust and Creusot proofs connect unsafe and safe Rust; export checked specs inside `srx-verify`. |
| [`10.1145/3793302.3793358`](https://doi.org/10.1145/3793302.3793358) | `validate` | [fuzzing](../research/fuzzing.md) | MSR 2026 checks 61,444 OSS-Fuzz bugs; track reproducible Rust crash severity inside `srx-verify`. |
| [`10.52202/085713-3857`](https://doi.org/10.52202/085713-3857) | `validate` | [verification](../research/verification.md) | CLEVER tests 161 non-leaky Lean proof tasks; require held-out checked specs in `srx-verify`. |
| [`10.1145/3797112`](https://doi.org/10.1145/3797112) | `baseline` | [fuzzing](../research/fuzzing.md) | Coverage metrics track FuzzBench bug ranks more reliably than single trials; report variance in `srx-verify`. |
| [`10.1145/3832783.3834619`](https://doi.org/10.1145/3832783.3834619) | `baseline` | [verification](../research/verification.md) | NL2VBench curates 762 Verus Rust tasks; track semantic match beside verifier pass rates in `srx-verify`. |
| [`10.1109/acsac67867.2025.00062`](https://doi.org/10.1109/acsac67867.2025.00062) | `threat` | [fuzzing](../research/fuzzing.md) | WAFFLED bypasses WAFs in 100% of tested frameworks; add differential parser fuzz targets inside `srx-verify`. |
| [`10.1145/3764860.3768333`](https://doi.org/10.1145/3764860.3768333) | `threat` | [verification](../research/verification.md) | CLAMS shows unsafe crypto assembly bypasses Rust checks; audit FFI assembly boundaries inside `srx-verify`. |
| [`10.1145/3832100`](https://doi.org/10.1145/3832100) | `counterpoint` | [fuzzing](../research/fuzzing.md) | LLM triage cuts OWASP false positives to 6.3% but risks dropped defects; keep raw SARIF in `srx-verify`. |
| [`10.1145/3839525`](https://doi.org/10.1145/3839525) | `counterpoint` | [verification](../research/verification.md) | Same-prompt LLM tests share correlated errors; require independent or dissociative checks in `srx-verify`. |
| [`10.3390/info17121296`](https://doi.org/10.3390/info17121296) | `adopt` | [fuzzing](../research/fuzzing.md) | Generics-aware rustdoc API graphs generate compilable Rust fuzz targets; automate harness drafts in `srx-verify`. |
| [`10.1145/3832783.3834603`](https://doi.org/10.1145/3832783.3834603) | `adopt` | [verification](../research/verification.md) | VerusSeek retrieves verified contracts and invariants by type; reuse proof constructs inside `srx-verify`. |
| [`10.1145/3787851`](https://doi.org/10.1145/3787851) | `validate` | [fuzzing](../research/fuzzing.md) | Static mutation batch plans in `mutest-rs` cut Rust runtime over 52%; batch mutants in `srx-verify`. |
| [`10.1145/3793656.3793687`](https://doi.org/10.1145/3793656.3793687) | `validate` | [verification](../research/verification.md) | Cargo Sherlock catches risky crates via SMT trust costs; pair trust scores with license rules in `srx-verify`. |
| [`10.1145/3798205`](https://doi.org/10.1145/3798205) | `baseline` | [fuzzing](../research/fuzzing.md) | PoCo rescues seeds discarded by strict branches; baseline `srx-verify` corpus minimization against full corpora. |
| [`10.1145/3798266`](https://doi.org/10.1145/3798266) | `baseline` | [verification](../research/verification.md) | Pincer scopes demand-driven typestate analysis to raw pointers; baseline `srx-verify` unsafe-Rust static checks. |
| [`10.1145/3767295.3803614`](https://doi.org/10.1145/3767295.3803614) | `threat` | [fuzzing](../research/fuzzing.md) | Low-risk changes cause 78.1% of cloud incidents; keep small patches inside `srx-verify` regression fuzzing. |
| [`10.1145/3797128`](https://doi.org/10.1145/3797128) | `threat` | [verification](../research/verification.md) | SugBreaker exposes faulty `rustc` fix suggestions; re-verify compiler quick fixes inside `srx-verify`. |
| [`10.1145/3832157`](https://doi.org/10.1145/3832157) | `counterpoint` | [fuzzing](../research/fuzzing.md) | Bisection alone misses duplicate compiler bugs; pair `git bisect` with pass signatures in `srx-verify`. |
| [`10.1016/j.infsof.2026.108343`](https://doi.org/10.1016/j.infsof.2026.108343) | `counterpoint` | [verification](../research/verification.md) | Global lock-graph tracking slows uncontended Rust; keep `srx-verify` deadlock checks off hot paths. |
| [`10.1145/3798257`](https://doi.org/10.1145/3798257) | `adopt` | [fuzzing](../research/fuzzing.md) | RandSet shrinks fuzz corpora via CFG frontier set cover; bound queue growth in `srx-verify` campaigns. |
| [`10.1145/3832783.3837559`](https://doi.org/10.1145/3832783.3837559) | `adopt` | [verification](../research/verification.md) | LeetProof validates specs with property tests first; run randomized checks before `srx-verify` proofs. |
| [`10.1145/3723159`](https://doi.org/10.1145/3723159) | `validate` | [fuzzing](../research/fuzzing.md) | Short CI runs expose most bugs via saturated corpus replay; replay stored corpora first in `srx-verify`. |
| [`10.1145/3832783.3834410`](https://doi.org/10.1145/3832783.3834410) | `validate` | [verification](../research/verification.md) | COHEC keeps LLM heap proposals outside the verifier TCB; gate `srx-verify` fixtures on proof checks. |
| [`10.1109/access.2026.3709806`](https://doi.org/10.1109/access.2026.3709806) | `baseline` | [fuzzing](../research/fuzzing.md) | Hardware fuzz survey maps HDL feedback limits; guide `srx-verify` simulator fuzz target selection. |
| [`10.1007/s10703-026-00502-y`](https://doi.org/10.1007/s10703-026-00502-y) | `baseline` | [verification](../research/verification.md) | SLAM at 25 reviews CEGAR refinement; base `srx-verify` loops on explicit counterexample replay. |
| [`10.1145/3828523.3857072`](https://doi.org/10.1145/3828523.3857072) | `threat` | [fuzzing](../research/fuzzing.md) | RunaSan flags C-sanitizer gaps on Rust; target `srx-verify` checks at unsafe and FFI boundaries. |
| [`10.1145/3830454.3846593`](https://doi.org/10.1145/3830454.3846593) | `threat` | [verification](../research/verification.md) | ZEBRA finds under-constrained zkVM proof flaws; check receipt uniqueness inside `srx-verify`. |
| [`10.1145/3832249`](https://doi.org/10.1145/3832249) | `counterpoint` | [fuzzing](../research/fuzzing.md) | Static-config fuzzers miss option-gated bugs; mutate `.srx` flags with payloads in `srx-verify`. |
| [`10.1609/aaai.v40i17.38445`](https://doi.org/10.1609/aaai.v40i17.38445) | `counterpoint` | [verification](../research/verification.md) | Classical SMT times out on quantified UFs; keep solver caps, Unknown verdicts, and fallback in `srx-verify`. |
| [`10.1145/3832277`](https://doi.org/10.1145/3832277) | `adopt` | [fuzzing](../research/fuzzing.md) | RICE turns past Rust issues into ICE fuzz tests; seed `srx-verify` regression fuzzers from bug history. |
| [`10.1145/3763122`](https://doi.org/10.1145/3763122) | `adopt` | [verification](../research/verification.md) | Place Capability Graphs model Rust borrows; reuse compiler capability graphs inside `srx-verify`. |
