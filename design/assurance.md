# Preventive Dev-Time and Agent-Time Assurance for Sharbh

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Date:** `2026-12-29`
* **Status:** Implemented (Track A + Wing Controls Verified)
* **Standard:** ASD-STE100 Issue 9
* **References:** [design/README.md](./README.md) | [design/architecture.md](./architecture.md) | [design/proof.md](./proof.md) | [design/landscape.md](./landscape.md) | [specs/proto.md](../specs/proto.md) | [specs/kernel.md](../specs/kernel.md) | [specs/verify.md](../specs/verify.md) | [AGENTS.md](../AGENTS.md) | [Shulni](https://github.com/Tantrh/shulni) | [Prangri](https://github.com/Tantrh/prangri) | [Mandrh](https://github.com/Tantrh/mandrh)

## Overview

This document defines eight preventive `Track A` security controls for Sharbh (`SRX-ASSURE-01..08`).
Control `SRX-ASSURE-04` (memory non-amplification) is implemented across `srx-proto`, `srx-store`, `srx-index`, and `srx-dream`.
All eight controls stay inside the `44`-crate workspace with zero new crates.
Idle RSS stays below `50 MiB` (`srxd`) and `40 MiB` (`srx-verify`), and `Lane0` stays below `200 ms`.
All edits keep the `Apache-2.0` license, `#![forbid(unsafe_code)]`, and `N-1`/`N-4` wire compatibility.

### Clean-Room Boundary

The private repository `./mycelium` (`EtharaLabs/mycelium`, all rights reserved) provides abstract security concepts only.
No code, prompts, templates, taxonomies, or schemas cross from `./mycelium` into Sharbh.
All types, rules, tests, and documents in this design are clean-room `Apache-2.0` work.

### Document Scope Split

This document specifies `sharbh` `v0.1.0` `Track A` controls only.
Wing controls, including `Mandrh` `SPDM 1.3` peripheral verification, live in their wing repositories.

### Key Terms

| Term | Definition |
| :--- | :--- |
| `ADE` | Agentic Development Environment. |
| `Track A` | Pure-Rust `sharbh` runtime with no build dependency on external wings. |
| `Track B` | Excluded language (`Shulni`) and GUI toolkit (`Prangri`) wing repositories. |
| `Wing` | Sibling repository (`Shulni`, `Prangri`, or `Mandrh`) linked by HTTPS pointer. |
| `Interop` | Optional external binary or protocol target that Sharbh does not replace. |
| `Active Pointer` | Short redirect file in `sharbh` that links to a wing repository. |
| `Six Surfaces` | `CLI`, `TUI`, `Desktop GUI`, `Web`, `Mobile/Tablet`, and `--kiosk-tv`. |
| `Lane0` / `Lane1` / `Lane2` | Save/edit gate (`< 200 ms`), pre-PR gate, and deep release gate. |
| `Bucket D` / `Bucket N` | Deterministic proof checks vs non-deterministic model checks capped below proof. |
| `ShipEligible` / `HOLD` | Pass disposition (`0`) vs pause for review (`srx_proto::HOLD_EXIT_CODE = 75`). |
| `N-1` / `N-4` | Previous one and four minor protocol versions supported for wire compatibility. |
| `CAS` | Content-addressed blob store addressed by `BLAKE3` (`ContentDigest`). |
| `DSSE` / `JCS` | Dead Simple Signing Envelope and RFC 8785 JSON Canonicalization Scheme. |
| `K-INV-12` / `K-INV-15` | Secret-redaction rule and compile-time `cargo tree` dependency wall (`specs/kernel.md`). |
| `V-INV-04` | Failed self-test yields `UnknownReason::DetectorInert` and `Disposition::Block` (`specs/verify.md`). |
| `TrustRank` | Provenance lattice: `UntrustedExternal`, `RepoUnverified`, `ToolOutput`, `VerifiedArtifact`, `OperatorSigned`. |
| `AssuranceRank` | Evidence lattice where `UnverifiedCandidate` ranks below `DeterministicProof`. |
| `Scoped Edit Lease` | Inner-loop mode that runs `Lane0` checks without full-history scans. |
| `LinearSecretMatcher` | Prefix-based secret scanner inside `srx-policy`. |
| `HardenedGitRunner` | Subprocess wrapper in `srx-vcs` for Git 3.0 `SHA-256` and `reftable` repositories. |
| `ADEMARK_MAX_SRXD_IDLE_RSS_MIB` | Constant in `srx-verify/src/bench.rs` that sets the `50 MiB` `srxd` idle RSS cap. |
| `rule_pack_sha256` | SHA-256 digest of the active verification rule set. |
| `NativeCedar` | First-party `srx-agent` loop guarded by `Cedar` policy evaluation. |
| `ByoProxyInjected` | External CLI agent routed through the local HTTP and tool proxy. |
| `ByoOAuthEscrow` | External CLI agent that uses daemon-held OAuth token escrow. |
| `OsSandboxOnly` | Diagnostic mode for an external binary confined by OS sandbox without tool inspection. |
| `e-values` | Statistical test ratios used for sequential anomaly detection. |
| `CanonicalFact` / `DreamJournalRecord` | Memory records protected by `SRX-ASSURE-04` non-amplification across `srx-index`, `srx-dream`, and `srx-store`. |

### Standards and Literature Mapping

| Reference | Scope | Mapped Control |
| :--- | :--- | :--- |
| `NIST SP 800-218` | Secure software development and artifact provenance baseline. | `SRX-ASSURE-06`, `SRX-ASSURE-08` |
| [arXiv:2111.00169v2](https://arxiv.org/abs/2111.00169v2) | *Trojan Source*: invisible Unicode and BiDi override defenses. | `SRX-ASSURE-01` |
| [arXiv:2510.19207v2](https://arxiv.org/abs/2510.19207v2) | *DataFilter*: prompt-injection data isolation for untrusted inputs. | `SRX-ASSURE-02` |
| [arXiv:2606.04425v2](https://arxiv.org/abs/2606.04425v2) | Cross-session stored prompt injection across memories and tools. | `SRX-ASSURE-04` |
| [doi:10.1145/3649835](https://doi.org/10.1145/3649835) | *Cedar*: fast, safe policy authorization language. | `NativeCedar`, `SRX-ASSURE-01` |
| [in-toto (W2967772953)](https://openalex.org/W2967772953) | Signed supply-chain layouts and offline link attestations. | `SRX-ASSURE-06`, `SRX-ASSURE-08` |

## The Problem

Seven gaps weaken preventive security in current Sharbh `Track A` (`v0.1.0`):

1. Raw JSON arguments enter policy checks and `ToolProvider::execute` without canonicalization or Unicode scans (`SRX-ASSURE-01`).
2. Untrusted diff hunks enter `Bucket N` prompts without explicit data-block delimiters (`SRX-ASSURE-02`).
3. `ApprovalCard` frames lack negotiated taint provenance for each approval across all six surfaces (`SRX-ASSURE-03`).
4. Worktree scans miss secrets stored in commit blobs between `base` and `head` (`SRX-ASSURE-05`).
5. `ingest_sarif_bytes` accepts an unverified boolean flag without a pinned `TrustRoot` or `target_tree_oid` check (`SRX-ASSURE-06`).
6. `ParsedWasmModule::parse` skips unknown sections through `_ => {}` and skips non-function export checks (`SRX-ASSURE-07`).
7. Operators lack a split between inner-loop edits, `srx verify gate`, daemon-cached self-tests, and `srx doctor --assurance` (`SRX-ASSURE-08`).

## Goals

* **G-1 (`SRX-ASSURE-01`):** Canonicalize tool arguments at `srx-agent` ingress. Scan them before `Cedar` policy evaluation and execution.
* **G-2 (`SRX-ASSURE-02`):** Wrap untrusted diffs in data delimiters on `Bucket N` prompts. Keep `HEAD` pragmas intact.
* **G-3 (`SRX-ASSURE-03`):** Negotiate `EXT_TAG_ASSURANCE_CARD` (`0x0008`) under `CapFlags::ASSURANCE_V1` (`1 << 49`). Keep `N-1`/`N-4` `v1` digests identical.
* **G-4 (`SRX-ASSURE-05`):** Scan commit blobs in `base..head` inside `srx-vcs`. Return `RangeScanOutcome::ResourceExhausted` (`HOLD`, exit `75`) on cap limits.
* **G-5 (`SRX-ASSURE-06`):** Verify `SARIF 2.1.0` attestations against an external pinned `TrustRoot`. Reject replay nonces through `SqliteNonceReplayStore`.
* **G-6 (`SRX-ASSURE-07`):** Enforce a fail-closed section allowlist in `ParsedWasmModule::parse` for the synthetic `i32` MVP subset.
* **G-7 (`SRX-ASSURE-08`):** Keep `Lane0` below `200 ms`. Route `"srx_assure_v1"` records through `srxd`. Preserve the `44`-crate cap.

## Non-Goals

* Post-deploy penetration tests, helpdesk voice drills, and third-party regulator audits stay outside the ADE.
* This design adds zero crates to the `44`-crate `sharbh` workspace.
* Wing controls, including `Mandrh` `SPDM 1.3` peripheral verification, stay in their wing repositories.
* Optional `CAS` evidence pins are implemented through `--cas-dir`, `--state-dir`, and `srx audit verify-bundle --cas-dir`.

## Critical User Journeys (CUJs)

* **CUJ 1 (Blocked Tool Call with Hidden Data):** An agent emits duplicate JSON keys or a BiDi override. `srx-agent` blocks the call before `Cedar` and writes an audit event.
* **CUJ 2 (Data-Framed Diff and Tainted Approval):** A `Bucket N` review receives a diff inside escaped data delimiters. A tainted `ApprovalCard` shows negotiated `0x0008` provenance on all six surfaces.
* **CUJ 3 (Fast Edit Loop and Pre-PR Gate):** A developer edits inside a `Scoped Edit Lease` (`Lane0` below `200 ms`). The developer runs `srx verify gate --base <oid> --head <oid>`. The gate detects commit-blob secrets, forged `SARIF`, and disallowed Wasm sections.
* **CUJ 4 (Operator Posture Check):** An operator runs `srx doctor --assurance --json`. The command prints `DoctorAssuranceSummary` with probe status, `landlock_abi`, execution mode, and liveness health.
* **CUJ 5 (Offline Audit Bundle Check):** An auditor runs `srx audit verify-bundle` on an `AuditProofBundleV1` file written by `--bundle-out`. The command verifies the `HubDsseEnvelope` signature offline.

## Technical Plan

### 1. Control Architecture and Data Flow

```mermaid
flowchart LR
  subgraph AgentPath["Agent Tool Path"]
    LLM["LLM Tool Call"] --> Ing["srx-agent ingress (SRX-ASSURE-01)"]
    Ing --> Cedar["Cedar Policy Engine (unchanged)"]
    Cedar --> Card["srxd ApprovalCard (SRX-ASSURE-03, 0x0008)"]
    Card --> Kit["srx-kit assurance.rs (6 Surfaces)"]
  end
  subgraph DiffPath["Bucket N Review Path"]
    Diff["Untrusted Bucket N Diff"] --> Frame["srx-agent data frame (SRX-ASSURE-02)"]
    Frame --> Prompt["Bucket N Prompt"]
  end
```

```mermaid
flowchart LR
  Gate["srx verify gate (SRX-ASSURE-08)"] --> Vcs["srx-vcs in-process (SRX-ASSURE-05)"]
  Gate --> Sarif["srx-verify in-process (SRX-ASSURE-06)"]
  Gate --> Wasm["srx-wasm subprocess (SRX-ASSURE-07)"]
  Vcs -->|"live daemon"| Outbox["srxd CMD_AUDIT_ENVELOPE (0x0315)"]
  Sarif -->|"live daemon"| Outbox
  Wasm -->|"live daemon"| Outbox
  Outbox --> Drain["srxd drain_outbox"]
  Drain --> Db["srx-audit.db (single writer)"]
  Gate -->|"daemonless CI"| Bundle["AuditProofBundleV1 (HubDsseEnvelope)"]
  Bundle --> Verify["srx audit verify-bundle (CUJ 5)"]
```

### 2. Agent-Layer Controls (`SRX-ASSURE-01`, `SRX-ASSURE-02`, `SRX-ASSURE-03`)

#### `SRX-ASSURE-01` — Tool-Call Ingress Canonicalization

Create a shared helper module `crates/srx-policy/src/json_guard.rs` and re-export it from `crates/srx-policy/src/lib.rs`.
`srx-agent`, `srx-verify`, and `srx-vcs` already depend on `srx-policy`, so this adds zero new crate dependencies.
This replaces duplicate ad-hoc BiDi checks with one shared helper that covers Variation Selectors.

* **Shared parser:** `parse_json_no_duplicate_keys(raw: &[u8], max_depth: usize) -> Result<serde_json::Value, String>` uses a custom recursive `serde::de::Visitor`.
  It rejects duplicate keys inside nested objects and arrays and enforces `MAX_JSON_DEPTH = 64`.
  `srx_kernel::canonicalize_json_str` alone keeps the last duplicate key because `serde_json::from_str` allows duplicates.
* **Shared Unicode scan:** `has_forbidden_unicode(s: &str, mode: UnicodeScanMode) -> bool` extends `srx_policy::is_invisible_format` with Variation Selectors (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`).
  Scan runs on decoded Rust strings, so `\u202E` and surrogate-pair escapes fail the check.
* **Scan modes:** `UnicodeScanMode::StrictIdentifier` rejects all listed characters.
  `UnicodeScanMode::ContentText` allows `U+200C` (ZWNJ), `U+200D` (ZWJ), and `U+FE0F` (VS-16 emoji selector).
  `ContentText` still rejects BiDi overrides, Unicode Tags (`U+E0000..=U+E007F`), `U+FE00..=U+FE0E`, `U+E0100..=U+E01EF`, and other invisible format characters (`U+00AD`, `U+200B`, `U+FEFF`, `U+2060..=U+2065`).

Create `crates/srx-agent/src/ingress.rs` and expose `canonicalize_tool_args(raw_json: &str) -> Result<String, AgentError>`.

* **Size cap and shape:** Reject raw JSON above `MAX_TOOL_ARGS_BYTES = 256 * 1024`. Require a top-level JSON object.
* **Key classifier:** Define `CONTENT_VALUE_KEYS = &["content", "body", "text", "patch", "diff", "replacement", "new_str", "old_str", "new_text", "old_text", "message", "summary", "note"]`.
  Scan all object keys and non-allowlisted string values with `StrictIdentifier`.
  Scan values under `CONTENT_VALUE_KEYS` with `ContentText`.
* **Canonical form and call order:** Canonicalize validated objects with `srx_kernel::to_jcs` (`DefaultPreCompressHook` in `crates/srx-agent/src/types.rs`).
  In `AgentLoopRunner` (`crates/srx-agent/src/loop_exec.rs`), overwrite `call.arguments` before `self.evaluate_tool_policy(&call)` and `ToolProvider::execute`.
  Both `Cedar` policy evaluation and tool execution inspect identical canonical JCS.
* **Denial path:** Emit `"srx_assure_v1"` (`AuditCategory::PolicyDecision`) and return `AgentError::PolicyDenied { reason }`.
  Keep `AgentToolPolicyInput` (`crates/srx-policy/src/gate.rs`) and the `Cedar` schema (`crates/srx-policy/src/engine.rs`) unchanged.

#### `SRX-ASSURE-02` — Data Frame for Untrusted Diffs

Create `crates/srx-agent/src/framing.rs` for `Bucket N` prompts only.
This control adds zero `tree-sitter` grammars to `srx-index`, zero IPC opcodes, and zero comment storage in `CAS`.
`crates/srx-agent/src/contract.rs` reserves `<<<SRX_TOOL_JSON>>>` for model tool calls, so diff data uses distinct delimiters.

* **Limits and strip rules:** Reject input above `MAX_UNTRUSTED_DIFF_BYTES = 1024 * 1024`.
  Strip ANSI CSI/OSC sequences and characters matched by `has_forbidden_unicode(_, StrictIdentifier)` while `\n` and `\t` stay intact.
* **Escape and digest:** Replace every `SRX_UNTRUSTED_DATA_` occurrence with `SRX_UNTRUSTED_DATA_ESC_`.
  Compute `sha256_prefix_16` (first `8` bytes as lowercase hex) over the escaped UTF-8 bytes.
* **Envelope:** Wrap output between `--- SRX_UNTRUSTED_DATA_BEGIN <hex16> ---` and `--- SRX_UNTRUSTED_DATA_END <hex16> ---`.
* **Isolation limit:** This frame reduces prompt injection on `Bucket N` reviews. Final decisions rely on `Bucket D` subordination (`specs/verify.md` §1.3).
  Keep all `HEAD` file pragmas and comments intact for `Bucket D` compilers and verifiers.

#### `SRX-ASSURE-03` — Negotiated Approval Provenance

Allocate `CapFlags::ASSURANCE_V1 = 1 << 49` and `EXT_TAG_ASSURANCE_CARD: u16 = 0x0008` in `crates/srx-proto/src/version.rs`.
Add `CapFlags::ASSURANCE_V1` to `DaemonRuntime::DAEMON_SUPPORTED_CAPS` in `crates/srxd/src/lib.rs` so handshake negotiation retains bit `49`.

| `CapFlags` Bit | Identifier | State |
| :--- | :--- | :--- |
| `0..=48` | Shipped flags through `CHAT_STREAM_V1` (`1 << 48`) | Active in `crates/srx-proto/src/version.rs` |
| `1 << 49` | `CapFlags::ASSURANCE_V1` | Allocated by this design |
| `1 << 50..=63` | Unassigned | Free |

Encode `0x0008` with `flags = EXT_TLV_MUST_UNDERSTAND` (`0x01`), `postcard` payload, `MAX_ASSURANCE_CARD_EXT_BYTES = 256`, and `MAX_TAINT_ORIGIN_LABEL_BYTES = 128`.
Single-card RPCs carry `0x0008` inside `RpcEnvelope::ext_bytes`.
Batched `CMD_APPROVAL_LIST` carries optional `#[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub assurance_exts: BTreeMap<[u8; 16], AssuranceCardExtV1>` keyed by `request_id`.
Host and session status labels stay on `srx-kit` session state.

| `AssuranceCardExtV1` Field | Type | Constraint |
| :--- | :--- | :--- |
| `schema_ver` | `u8` | Must equal `1`. |
| `source_trust_rank` | `TrustRank` | Provenance rank of the input that triggered the approval. |
| `taint_origin_label` | `String` | At most `128 B`; ASCII `0x20..=0x7E` only (no `0x7F`, `\r`, `\n`, or `\t`). |

* **Derives and helpers:** Derive `Debug, Clone, PartialEq, Eq, Serialize, Deserialize` with `#[serde(deny_unknown_fields)]`.
  Expose `validate(&self) -> Result<(), ProtoError>`, `encode_tlv(&self) -> Result<Vec<u8>, ProtoError>`, and `decode_tlv(bytes: &[u8]) -> Result<Self, ProtoError>`.
* **Digest method:** Add `pub fn card_display_digest_for_caps(&self, caps: CapFlags, assurance_ext: Option<&AssuranceCardExtV1>) -> Result<Sha256Digest, ProtoError>` on `ApprovalCard` (`crates/srx-proto/src/surfaces.rs`).
  Preimage: `"srx.card.v1\0"` plus canonical `v1` fields.
  Append `"srx.card.assure.v1\0"` plus canonical TLV bytes only when `caps` contains `ASSURANCE_V1` and `assurance_ext` is `Some`.
* **Backward compatibility:** When `ASSURANCE_V1` is absent (`N-1` or `N-4` peers), omit `0x0008` and `assurance_exts`. The `v1` digest stays byte-identical.
* **Anti-strip check:** Use `ApprovalCard.tainted: bool` (`crates/srx-proto/src/surfaces.rs`) to detect absent `0x0008`.
  Reject `0x0008` without `ASSURANCE_V1` (`ProtoError::InvalidPayload("unexpected 0x0008 without ASSURANCE_V1")`).
  Reject `self.tainted == true` with `assurance_ext == None` when `ASSURANCE_V1` is active (`ProtoError::InvalidPayload("missing 0x0008 on tainted card")`).
* **Disjoint tag test:** Assert unique `EXT_TAG_*` IDs across `version.rs` (`0x0001..=0x0008`) and `codec.rs` (`0x0010..=0x0013`).
* **Surface ViewModel:** Create `crates/srx-kit/src/assurance.rs` outside `#[cfg(feature = "editor")]`-gated `overlay.rs`.
  Note: `--no-default-features` drops `editor` and `srx-proto/std` for `wasm32`, while `serde`, `serde_json`, `sha2`, and `thiserror` keep `std` enabled.
  Define `AssuranceBannerTone::{Passed, ReviewNeeded, Blocked}` and `AssuranceBannerViewModel { tone: AssuranceBannerTone, headline: String, detail: String, taint_label: Option<String> }` (`Debug, Clone, PartialEq, Eq, Serialize, Deserialize`).
  Expose `pub fn format_assurance_banner(tone: AssuranceBannerTone, detail: &str, ext: Option<&AssuranceCardExtV1>) -> AssuranceBannerViewModel` and re-export all three from `crates/srx-kit/src/lib.rs`.

### 3. Code-Layer Controls (`SRX-ASSURE-05`, `SRX-ASSURE-06`, `SRX-ASSURE-07`)

#### `SRX-ASSURE-05` — Bounded Revision-Range Secret Scan

Add `RangeScanBudget`, `RangeScanCap`, `SecretRangeHit`, `RangeScanOutcome`, and `VcsReader::scan_range_secrets` in `crates/srx-vcs/src/types.rs`.
Implement `scan_range_secrets(&self, base: &Oid, head: &Oid, budget: &RangeScanBudget) -> Result<RangeScanOutcome, VcsError>` on `GixVcsReader` (`crates/srx-vcs/src/gix_reader.rs`).
Do not add `srx-vcs` or `gix` to `srx-verify`. Do not add `pack_idx_watermarks` or `MinuteRollup` mutations.

* **`RangeScanBudget` (`Default`):** `max_commits: u32 = 1_000`, `max_blobs: u32 = 10_000`, `max_total_bytes: u64 = 64 * 1024 * 1024`, `max_single_blob_bytes: u64 = 8 * 1024 * 1024`, `max_wall_ms: u64 = 10_000`, `chunk_bytes: usize = 64 * 1024`, `overlap_bytes: usize = 4 * 1024`.
* **`RangeScanOutcome`:** `Clean`, `Hits(Vec<SecretRangeHit>)`, or `ResourceExhausted { cap: RangeScanCap, scanned_blobs: u32, scanned_bytes: u64 }`.
  `SecretRangeHit` stores `{ commit_oid: Oid, blob_oid: Oid, path_redacted: String, rule_id: String, byte_offset: u64 }` with zero secret plaintext (`K-INV-12`).
* **Read paths:** Update `GixVcsReader` (which today loads full blobs into memory) to check blob size before scan.
  Return `ResourceExhausted` immediately if a blob exceeds `8 MiB` or if `base` is missing or shallow.
  Scan each unique blob in `64 KiB` windows with `4 KiB` overlap through `LinearSecretMatcher` (`srx-policy`).
  Deduplicate hits by `(blob_oid, rule_id, byte_offset)` across overlap windows.
  Decode chunks with lossy UTF-8. For Git 3.0 `SHA-256`/`reftable`, stream `git cat-file --batch` stdout through `HardenedGitRunner` and kill the process at `max_wall_ms`.
* **Counters and cache:** Count unique blob bytes (excluding overlap re-reads) toward `max_total_bytes`.
  Record crate-local `AtomicU64` counters (`SCAN_BLOBS_TOTAL`, `SCAN_BYTES_TOTAL`, `SCAN_EXHAUSTED_TOTAL`, `Ordering::Relaxed`).
  Key cached results by `(base_oid, head_oid, rule_pack_sha256)`, never by `tree_sha384` alone.
* **FD-based SQLite custody:** Do not add `DbCustodyLock` to `srx-sys/src/lock.rs`.
  Promote FD-based `chmod_sidecars_0600_nofollow` (`crates/srx-store/src/ddl.rs`, `O_NOFOLLOW | O_NONBLOCK` with `file.metadata()`) to `crates/srx-sys/src/fs.rs::enforce_sqlite_sidecar_custody_0600(db_path: &Path) -> Result<(), SysError>`.
  Call it from both `srx-store/src/ddl.rs` and `SqliteVerifyCache::open` (`crates/srx-verify/src/lanes.rs`) before and after `PRAGMA journal_mode = WAL`.
  On Windows, verify non-symlink regular files; skip absent `-wal` or `-shm` before WAL creation.

#### `SRX-ASSURE-06` — Pinned `SARIF 2.1.0` Attestation

Keep `TrustRoot` (`crates/srx-verify/src/types.rs`) unchanged. Do not conflate `ConfigLayer::OrgMdm` with `TrustRank`.
The operator or `ConfigLayer::OrgMdm` supplies an external pinned `TrustRoot` JSON file through `--trust-root <path>`.
Never trust a root embedded inside the attestation bundle.

* **Types:** Add `tool: Option<RawSarifTool>` (`driver: Option<RawSarifDriver> { name: Option<String> }`) to `RawSarifRun` (`crates/srx-verify/src/sarif.rs`).
  Define `SHARBH_SARIF_PREDICATE_V1 = "https://sharbh.dev/attestation/sarif/v1"`, `SarifAttestationPredicate { scanner_tool_id: String, target_tree_oid: Oid, expires_ns: i64, replay_nonce: String }` (`#[serde(deny_unknown_fields)]`), and `SarifAttestationProof { dsse_envelope: DsseEnvelope }`.
* **Signature:** Update `ingest_sarif_bytes(bytes: &[u8], worktree_root: &ConfinedDir, expected_tree_oid: &Oid, now_ns: i64, attestation: Option<(&SarifAttestationProof, &TrustRoot, u64, &mut SqliteNonceReplayStore)>) -> Result<SarifIngestReport, VerifyError>`.
* **Checks:** Enforce `MAX_SARIF_BYTES` and call `srx_policy::parse_json_no_duplicate_keys(bytes, MAX_JSON_DEPTH)` before decode.
  When `attestation` is `None`, cap `SarifIngestReport` at `AssuranceRank::UnverifiedCandidate` and `TrustRank::UntrustedExternal`.
  When `Some`, verify Ed25519 signatures over `crate::dsse::dsse_pae` against `root.signers`.
  Call `crate::gates::verify_trust_root(root, last_seen_version, now_ns, &active_key_ids)`.
  Verify `subject[0].digest["sha256"] == sha256_hex(bytes)`, `target_tree_oid == *expected_tree_oid`, `scanner_tool_id == run_driver_name`, and `now_ns <= expires_ns`.
  Record `replay_nonce` inside persistent `SqliteNonceReplayStore` (`crates/srx-verify/src/pqc.rs`, `<state_dir>/verify-replay.db` with `enforce_sqlite_sidecar_custody_0600`).
  Valid attestations yield `AssuranceRank::DeterministicProof` and `TrustRank::VerifiedArtifact` on `SarifIngestReport`; mismatches return `VerifyError::InvalidInput`.
* **CLI flags:** Update `run_cli_sarif` (`crates/srx-verify/src/main.rs`) with `--attestation <path>`, `--tree-oid <hex>`, `--trust-root <path>`, `--replay-db <path>`, and optional `--now-ns <i64>` (defaults to host UTC clock).

#### `SRX-ASSURE-07` — Fail-Closed Core Wasm Section Allowlist

Update `ParsedWasmModule::parse(bytes: &[u8]) -> Result<Self, WasmError>` in `crates/srx-wasm/src/module.rs`.
`ParsedWasmModule::parse` targets the `v0.1.0` synthetic `i32` MVP subset (Sections `0, 1, 2, 3, 4, 5, 7, 10`).
Compiled Rust or C `wasm32` modules with Globals (`6`), Start (`8`), Element (`9`), Data (`11`), or DataCount (`12`) require `v0.4.0` `wasmparser` or `aot-wasmtime`.
Verify zero test regressions in `srx-wasm` before merge.

* **Section allowlist:** Replace `_ => {}` inside `match section_id` with `Err(WasmError::InvalidModule(format!("unsupported wasm section id {section_id}")))`.
  Sections `6` (Global), `8` (Start), `9` (Element), `11` (Data), `12` (DataCount), and IDs above `12` fail closed.
* **Custom section caps:** Limit Section `0` (Custom) to `MAX_CUSTOM_SECTIONS = 16` and `MAX_CUSTOM_BYTES = 64 * 1024` payload bytes per module.
* **Extra bytes and order:** Keep section order checks, duplicate checks, and the check for extra bytes active on all allowlisted sections (`0, 1, 2, 3, 4, 5, 7, 10`).
* **Export check:** In Section `7`, allow function exports (`0x00`) and declared linear `"memory"` export (`0x02`, index `0`).
  Reject exports with `0x01`, `0x03`, non-`"memory"` `0x02`, or `> 0x03` with `Err(WasmError::InvalidModule(format!("unsupported wasm export kind 0x{desc:02x}")))`.
  Enforce unique export names across all entries.

### 4. Audit Custody, Gate CLI, and Detector Liveness (`SRX-ASSURE-08`)

#### Single-Writer Audit Envelope

Define `ASSURANCE_EXT_JCS_KEY = "srx_assure_v1"` and `MAX_ASSURANCE_EXT_JCS_BYTES = 8 * 1024` in `crates/srx-kernel/src/audit.rs`.
This mirrors `FINOPS_EXT_JCS_KEY` (`FinOpsExtV1`) and stays below `srx-store::MAX_AUDIT_EXT_JCS_BYTES` (`64 KiB`).
`AUDIT_V1_DDL` stays frozen at `7` tables and `14` triggers.

| `AssuranceExtV1` Field | Type | Constraint |
| :--- | :--- | :--- |
| `schema_ver` | `u32` | Must equal `1`. |
| `control_id` | `String` | One of `SRX-ASSURE-01..08`. |
| `outcome` | `String` | One of `pass`, `hold`, `deny`, `exhausted`, or `inert`. |
| `tree_oid` | `Option<String>` | Lowercase `40`-character or `64`-character hex OID when present. |
| `liveness_digest_hex` | `Option<String>` | Lowercase `64`-character hex digest of the startup self-test. |

* **Derives and validation:** Derive `Debug, Clone, PartialEq, Eq, Serialize, Deserialize` with `#[serde(deny_unknown_fields)]`.
  Store `"srx_assure_v1"` inside `verify_receipts.ext_jcs` and `audit_events.payload_jcs` (`AuditCategory::PolicyDecision`).
* **RPC vs drain:** `CMD_AUDIT_ENVELOPE` (`0x0315`) writes worker events into `srx-kernel.db::audit_outbox`.
  It rejects `"srx_assure_v1"` payloads above `8 KiB` with `KernelError::Storage`.
  `srxd::drain_outbox` (`crates/srxd/src/lib.rs`) relays `audit_outbox` rows into `srx-audit.db` under the single-writer lock.
  `srx-verify` never opens `srx-audit.db` for write access.

#### Ship Verdict Receipts

`srx_policy::ship::seal` is the only function that can return `Ship`. It needs a `srx-verify` receipt and a `srx-oracle` receipt for one tree digest.

| Receipts | Cause | Disposition |
| :--- | :--- | :--- |
| One `Fail`, or two tree digests | A tool rejects the tree, or the tree changes during a run. | `Block` |
| One `Missing` | A tool is absent, slow, broken, or unreadable, or its scan is partial. | `Hold` |
| Two `Pass` | Both tools accept the same tree digest. | `Ship`, at most the release ceiling. |

`srx verify gate` collects the receipts when the operator passes these flags:

* `--oracle-db`, `--oracle-suite`, `--oracle-task`, and `--oracle-cmd`. These four flags go together.
* `--oracle-arg` for each holdout argument, and `--oracle-timeout-ms` (default `30000`, maximum `300000`).

The gate obeys these rules:

1. Find the two tools beside `srx` or in `SRX_LIBEXEC_DIR`. Do not search `PATH`.
2. Hash the tree with `srx-oracle hash` before the runs and after each run.
3. Run `srx-verify run --full` first. A pass without `"complete": true` is `Missing`.
4. Spend a holdout probe only after a verify pass.
5. Accept a holdout program only as a bare name or an absolute path outside the repository.
6. Record the tree digest, suite, task, program, and argument digest in the report field `subject`.

Without the flags, the gate cannot return `Ship`. It can return `ShipEligible` with exit `0`. A release job must read `disposition`, not only the exit code.

`CHECKPOINT_0F_REACHED` stays `false`, so the release ceiling is `ShipEligible`.

The gate has these limits:

* The operator selects the holdout program. `srx-oracle.db` does not bind a program to a suite.
* The tree hashes cannot detect a change that another process makes and reverts during one run.
* `srx-oracle` does not provide `OracleIsolation::Strict` (see [pty.md](../specs/pty.md)).

#### Gate CLI and Execution Seam

Add `srx-vcs = { workspace = true }` to `crates/srx/Cargo.toml` (`srx-vcs` carries zero `K-INV-15` forbidden crates).
`srx verify gate` runs `GixVcsReader::scan_range_secrets` (`SRX-ASSURE-05`) and `srx_verify::sarif::ingest_sarif_bytes` (`SRX-ASSURE-06`) in-process.
Add `--validate-module <path> --json` and `--self-test --json` to `crates/srx-wasm/src/main.rs`.
`srx verify gate --wasm <path>` invokes `srx-wasm` as a subprocess through `resolve_helper_bin_from`. This keeps `wasmtime` out of `srx`.

Add `VerifyAction::Gate` in `crates/srx/src/workers.rs` with these flags:

* `--repo <path>` (default `.`), `--base <oid>`, `--head <oid>` (required for range scan).
* `--sarif <path>` (optional), `--attestation <path>` (requires `--sarif`), `--trust-root <path>` (required with `--attestation`), `--tree-oid <hex>` (defaults to `--head` tree), `--replay-db <path>` (optional).
* `--wasm <path>` (optional, repeatable).
* `--bundle-out <path>` (optional), `--signing-key <path>` (required with `--bundle-out`), `--key-id <str>` (default `"org-gate-1"`), `--json`.

| Condition | Disposition | Exit Code |
| :--- | :--- | :--- |
| All checks pass | `ShipEligible` | `0` |
| `ResourceExhausted`, missing/shallow `base`, or `AvailabilityHold` | `HOLD` | `75` (`srx_proto::HOLD_EXIT_CODE`) |
| Secret hit, forged `SARIF`, invalid Wasm, or `UnknownReason::DetectorInert` | `Disposition::Block` | `1` |
| Invalid CLI arguments | `clap` usage error | `2` |

`--json` emits `VerifyGateReport { schema_ver: u32, disposition: Disposition, controls: Vec<GateControlResult>, exit_code: i32 }`.
In daemonless CI mode, `--bundle-out` writes an `AuditProofBundleV1` (`HubDsseEnvelope`, `crates/srx/src/audit.rs`) signed by `--signing-key`.
Verify bundles offline with `srx audit verify-bundle <path> --verifying-key-hex <hex>`.

#### Daemon-Hosted Liveness Cache and Posture Diagnostics

* **Liveness cache (`srxd` memory):** Host the cache inside `srxd` memory (not disposable workers or untrusted disk).
  Key entries by `(worker_kind, binary_sha256, rule_pack_sha256)` with `MAX_LIVENESS_CACHE_ENTRIES = 64` FIFO eviction.
  `liveness_digest_hex` equals `sha256("srx.liveness.v1\0" || worker_kind || binary_sha256 || rule_pack_sha256)`.
* **Owning-worker self-tests:** Scope `CMD_VERIFY_SELF_TEST` (`crates/srxd/src/lib.rs`) to `srx-verify`-owned checks (`SRX-ASSURE-06`).
  Run clean-twin and planted-positive startup fixtures in `srx-agent` (`01`), `srx` via `srx-vcs` (`05`), and `srx-wasm --self-test` (`07`).
* **`V-INV-04` alignment:** On failed self-test, record `UnknownReason::DetectorInert` and return `Disposition::Block` (exit `1`).
  Reserve `HOLD` (`75`) for `ResourceExhausted` and `AvailabilityHold`.
* **Posture diagnostics:** Mirror `DoctorIdentitySummary` (`crates/srx/src/diag.rs` and `srx doctor --identity` in `crates/srx/src/main.rs`).
  Add `--assurance` to `CoreCommands::Doctor` in `crates/srx/src/main.rs`.
  Add `AssuranceExecutionMode` (`NativeCedar`, `ByoProxyInjected`, `ByoOAuthEscrow`, `OsSandboxOnly`), `DoctorAssuranceSummary` (closed enums, booleans, `active_control_mask: u8`, `liveness_cache_ok: bool`, plus `sandbox_backend`, `egress_enforcement`, `can_enforce_airgap_alone`, and `landlock_abi` from `run_doctor_probes`), and `collect_assurance_doctor_summary(state_dir: &Path)`.
  Leave `DiagBundleV1` and `DiagBundleDto` unchanged.

### 5. Two-Tier Plain-English UX and Coverage Matrix

Sharbh splits developer interaction into two tiers to protect inner-loop speed:

1. **Inner Loop (`Scoped Edit Lease`, `Lane0` below `200 ms`):** Runs `SRX-ASSURE-01`, `02`, and `03` inline with concise pills (`Passed`, `Blocked`).
2. **Commit or PR Boundary (`srx verify gate`, `Lane1`):** Runs `SRX-ASSURE-05`, `06`, `07`, and `08` with banners (`Passed`, `Review Needed`, `Blocked`) through `AssuranceBannerViewModel`.

| Mode / Host | `01` | `02` | `03` | `05..07` | `08` | Operator Warning / Mitigation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `NativeCedar` | Full | Full | Full | Full | Full | Default mode. |
| `ByoProxyInjected` | Proxy JSON | Prompt only | Envelope only | Full via gate | Full | Pre-merge `srx verify gate` required. |
| `ByoOAuthEscrow` | Proxy JSON | Prompt only | Envelope only | Full via gate | Full | Pre-merge `srx verify gate` required. |
| `OsSandboxOnly` | None | None | None | Full via gate | Diagnostics only | Show amber warning; run `srx verify gate`. |
| Linux `Landlock ABI < 4` | Full | Full | Full | Full via gate | Full | Network mediation degraded; warn and use `seccomp` or container boundary. |

## Alternatives Considered

| Alternative | Pros | Cons | Decision |
| :--- | :--- | :--- | :--- |
| Place `SRX-ASSURE-01` JCS inside `srx-policy`. | Centralizes policy logic. | Creates a circular dependency (`srx-kernel` depends on `srx-policy`) and mutates `AgentToolPolicyInput`. | Reject; put `json_guard.rs` in `srx-policy` and JCS in `srx-agent`. |
| Strip comments with `tree-sitter` inside `srx-index`. | Removes comment text precisely. | Needs new grammar crates, adds IPC cost, and risks removal of live `HEAD` pragmas. | Reject; use data-envelope frames in `srx-agent`. |
| Hash `0x0008` into `card_display_digest` unconditionally. | Simpler single digest path. | Breaks `N-1` and `N-4` peers that do not know `0x0008`. | Reject; gate `0x0008` on `CapFlags::ASSURANCE_V1`. |
| Add `gix` and `pack_idx_watermarks` inside `srx-verify`. | Runs scans in one crate. | Duplicates VCS code, misses loose objects and Git 3.0 `SHA-256`/`reftable`, and risks `SIGBUS`. | Reject; keep `scan_range_secrets` in `srx-vcs`. |
| Trust a `TrustRoot` embedded inside `OfflineProofBundle`. | Self-contained input file. | Attacker can embed a forged root and sign arbitrary `SARIF`. | Reject; require an external pinned `--trust-root`. |
| Write a custom parser for Wasm Sections `6, 8, 9, 11, 12`. | Accepts more guest modules now. | Adds temporary parser complexity before `v0.4.0` `wasmparser`. | Reject; fail closed on synthetic `i32` MVP subset. |
| Open `srx-audit.db` directly from `srx-verify`. | Avoids daemon IPC hop. | Breaks single-writer lock held by `srxd`. | Reject; use `CMD_AUDIT_ENVELOPE` and `AuditProofBundleV1`. |
| Run statistical steganalysis or inline `e-values`. | Catches some hidden encodings. | Raises false-positive noise and exceeds `200 ms` `Lane0`. | Reject; use deterministic Unicode and duplicate-key checks. |

## Non-Functional Requirements

| Attribute | Target (`v0.1.0`) | Enforcement |
| :--- | :--- | :--- |
| `srxd` idle / peak RSS | `< 50 MiB` idle, `< 80 MiB` peak | `ADEMARK_MAX_SRXD_IDLE_RSS_MIB` benchmark gate. |
| `srx-verify` idle / peak RSS | `< 40 MiB` idle, `< 96 MiB` peak | Chunked `64 KiB` VCS reads and capped `SARIF` parse. |
| `srx verify gate` peak RSS | `< 96 MiB` | `max_single_blob_bytes = 8 MiB`, `srx-wasm` subprocess. |
| `Lane0` latency (p95) | `< 200 ms` | `srxd`-hosted liveness cache; no range scan on save. |
| Range scan bounds in VCS | `1_000` commits, `10_000` blobs, `64 MiB`, `8 MiB` blob, `10 s` | Returns `RangeScanOutcome::ResourceExhausted` (`HOLD 75`). |
| Workspace crate count | `44` crates (`0` added) | `cargo xtask docs check`. |
| Wire compatibility | Byte-identical `v1` digest without `ASSURANCE_V1` | Protocol compatibility tests in `srx-proto`. |
| Database custody | `0600`, no symlinks on DB, `-wal`, and `-shm` | `enforce_sqlite_sidecar_custody_0600` in `srx-sys/src/fs.rs`. |
| Memory safety and license | Zero `unsafe`; `Apache-2.0` allowlist | `#![forbid(unsafe_code)]` and `cargo deny check`. |

## SWOT Analysis

* **Strengths:** Zero new crates, pure-Rust memory safety, single-writer audit custody in `srxd`, and aligned `V-INV-04` failure semantics.
* **Weaknesses:** `Byo*` and `OsSandboxOnly` modes lose full tool-call visibility. `ParsedWasmModule` restricts `v0.1.0` to the synthetic `i32` MVP subset.
* **Opportunities:** Gives security teams offline `AuditProofBundleV1` receipts before CI or regulator review. Supports gradual migration from `Byo*` agents to `NativeCedar`.
* **Threats:** Developers may bypass `srx verify gate` unless branch protection requires it. Old Linux kernels (`Landlock ABI < 4`) weaken host mediation.

## STRIDE Threat Model

| Threat | Target Control | Attack Scenario | Mitigation |
| :--- | :--- | :--- | :--- |
| Spoofing | `SRX-ASSURE-06` | Attacker submits forged `SARIF` with `signed_attestation_valid = true`. | Require external pinned `TrustRoot` Ed25519 proof for `sha256`, `target_tree_oid`, and `tool.driver.name`. |
| Tampering | `SRX-ASSURE-01..03` | Duplicate keys or BiDi split checks; delimiter collision attacks `Bucket N`; MitM strips `0x0008`. | Canonicalize before `Cedar`; escape `SRX_UNTRUSTED_DATA_`; bind `0x0008` when `ASSURANCE_V1` is active. |
| Repudiation | `SRX-ASSURE-08` | Actor deletes local audit rows after a denial. | Relay `"srx_assure_v1"` through `CMD_AUDIT_ENVELOPE` and `srxd::drain_outbox` to `srx-audit.db`. |
| Information Disclosure | `SRX-ASSURE-05` | Agent commits a secret in an older commit and deletes it before `HEAD`. | Scan unique blobs across `base..head` with `LinearSecretMatcher` in `srx-vcs`. |
| Denial of Service | `SRX-ASSURE-05`, `07` | Oversized packfile, deep JSON, `SARIF` flood, or custom Wasm sections exhaust memory. | Cap depth (`64`), bytes, counts, and wall time; return `HOLD` (`75`) on range scan exhaustion. |
| Elevation of Privilege | `SRX-ASSURE-07`, UX | Unchecked Wasm section (`6, 8, 9, 11, 12, > 12`), `Byo*` bypass, or `Landlock ABI < 4`. | Reject non-allowlisted Wasm sections; warn on `Byo*` and `ABI < 4`; require pre-merge `srx verify gate`. |

## Competitive Positioning and TCO

Sharbh embeds preventive checks inside the ADE runtime instead of separate CI scanners or external audit platforms.
Zero extra sidecar daemons keep idle RSS below `50 MiB` (`srxd`) and `40 MiB` (`srx-verify`).
Local deterministic checks reduce redundant LLM re-review cost and shorten PR wait time.
Independent post-deploy penetration tests and compliance audits remain complementary external services.

## Jobs-to-be-Done, Personas, and Switching Costs

* **Application Developer:** Wants fast edits (`Lane0` below `200 ms`) and clear gate errors (`Passed`, `Review Needed`, `Blocked`).
* **Security Engineer:** Wants pinned `SARIF`, commit-range secret detection, and offline `AuditProofBundleV1` checks.
* **Platform Operator:** Wants one JSON posture command (`srx doctor --assurance --json`) with `landlock_abi`, sandbox backend, and liveness health.
* **Migration Costs:** Teams that run `Byo*` agents adopt `srx verify gate` first with zero workflow rewrite. Full `NativeCedar` migration follows later.

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Effect | Severity | Detection | Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| `Byo*` silent tool-call skip | External action reaches worktree without inspection. | High | `execution_mode` in `DoctorAssuranceSummary` | Emit amber warning; require pre-merge `srx verify gate`. |
| Range scan cap reached | Intermediate blob escapes secret scan. | High | `RangeScanOutcome::ResourceExhausted` | Return `HOLD` (`75`); require human review or smaller range. |
| Inert detector self-test | Control passes invalid input. | Critical | `srxd` startup self-test fixture | Return `UnknownReason::DetectorInert` and `Disposition::Block` (`1`). |
| `SqliteVerifyCache` symlink attack | Cache corruption or file overwrite. | High | `enforce_sqlite_sidecar_custody_0600` | Reject symlinks with `O_NOFOLLOW` and apply FD-based mode `0600`. |
| `N-1`/`N-4` peer lacks `ASSURANCE_V1` | Digest mismatch breaks approvals. | High | Capability negotiation check | Omit `0x0008` and `assurance_exts`; keep `v1` digest identical. |
| Replayed `SARIF` attestation | Stale clean report masks new issue. | High | `SqliteNonceReplayStore` lookup | Reject duplicate `replay_nonce` with `VerifyError::InvalidInput`. |

## Go-to-Market (GTM) Strategy

Ship all seven controls as default fail-closed posture in Sharbh `v0.1.0` with zero configuration required.
Start adoption with `Byo*` agents. Teams run `srx verify gate` on external-agent pull requests before they migrate to `NativeCedar`.
Publish sample receipts from `srx audit verify-bundle` and `srx verify drill` (`design/proof.md`). Security evaluators verify claims offline without vendor access.

## Detailed Implementation Plan

### Phase 1 — Wire, Custody, Audit, and UI Primitives

* **Modify `crates/srx-proto/src/version.rs`:** Add `CapFlags::ASSURANCE_V1 = 1 << 49`.
* **Modify `crates/srxd/src/lib.rs`:** Add `CapFlags::ASSURANCE_V1` to `DaemonRuntime::DAEMON_SUPPORTED_CAPS`.
* **Modify `crates/srx-proto/src/version.rs`:** Add `EXT_TAG_ASSURANCE_CARD: u16 = 0x0008` with `EXT_TLV_MUST_UNDERSTAND` (`0x01`).
* **Modify `crates/srx-proto/src/version.rs` (tests):** Assert disjoint `EXT_TAG_*` IDs across `version.rs` (`0x0001..=0x0008`) and `codec.rs` (`0x0010..=0x0013`).
* **Modify `crates/srx-proto/src/surfaces.rs`:** Add `AssuranceCardExtV1`, `MAX_ASSURANCE_CARD_EXT_BYTES = 256`, `MAX_TAINT_ORIGIN_LABEL_BYTES = 128`, `validate`, `encode_tlv`, and `decode_tlv`.
* **Modify `crates/srx-proto/src/surfaces.rs`:** Add `ApprovalCard::card_display_digest_for_caps(&self, caps, assurance_ext) -> Result<Sha256Digest, ProtoError>`. Enforce anti-strip with `self.tainted`.
* **Modify `crates/srx-proto/src/daemon_rpc.rs`:** Add optional `assurance_exts: BTreeMap<[u8; 16], AssuranceCardExtV1>` to `CMD_APPROVAL_LIST` response.
* **Modify `crates/srx-sys/src/fs.rs` and `lib.rs`:** Promote FD-based `chmod_sidecars_0600_nofollow` as `enforce_sqlite_sidecar_custody_0600(db_path: &Path) -> Result<(), SysError>`.
* **Modify `crates/srx-store/src/ddl.rs`:** Replace local `chmod_sidecars_0600_nofollow` body with a call to `srx_sys::enforce_sqlite_sidecar_custody_0600`.
* **Modify `crates/srx-kernel/src/audit.rs` and `lib.rs`:** Add `ASSURANCE_EXT_JCS_KEY = "srx_assure_v1"`, `MAX_ASSURANCE_EXT_JCS_BYTES = 8 * 1024`, and `AssuranceExtV1`.
* **Modify `crates/srx-store/src/audit_db.rs`:** Reject `"srx_assure_v1"` payloads above `8 KiB` with `KernelError::Storage` on ingest.
* **Create `crates/srx-kit/src/assurance.rs`:** Add `AssuranceBannerTone`, `AssuranceBannerViewModel`, and `format_assurance_banner`.
* **Modify `crates/srx-kit/src/lib.rs`:** Re-export `assurance` unconditionally outside `#[cfg(feature = "editor")]`.

### Phase 2 — Shared JSON Guard and Agent-Layer Controls

* **Create `crates/srx-policy/src/json_guard.rs`:** Add `MAX_JSON_DEPTH = 64`, `UnicodeScanMode`, `has_forbidden_unicode`, and `parse_json_no_duplicate_keys`.
* **Modify `crates/srx-policy/src/lib.rs`:** Re-export `json_guard` symbols for `srx-agent` and `srx-verify`.
* **Create `crates/srx-agent/src/ingress.rs`:** Add `MAX_TOOL_ARGS_BYTES = 256 * 1024`, `CONTENT_VALUE_KEYS`, and `canonicalize_tool_args`.
* **Modify `crates/srx-agent/src/loop_exec.rs`:** Replace `call.arguments` with `canonicalize_tool_args` output inside `AgentLoopRunner` before `evaluate_tool_policy`.
* **Modify `crates/srx-agent/src/loop_exec.rs`:** Emit `"srx_assure_v1"` (`AuditCategory::PolicyDecision`) before `AgentError::PolicyDenied` returns.
* **Create `crates/srx-agent/src/framing.rs`:** Add `MAX_UNTRUSTED_DIFF_BYTES = 1024 * 1024` and `frame_untrusted_diff(raw: &str) -> String`.
* **Modify `crates/srx-agent/src/lib.rs`:** Re-export `ingress` and `framing`.

### Phase 3 — Code-Layer Controls (`srx-vcs`, `srx-verify`, `srx-wasm`)

* **Modify `crates/srx-vcs/src/types.rs` and `lib.rs`:** Add `RangeScanBudget`, `RangeScanCap`, `SecretRangeHit`, `RangeScanOutcome`, and `VcsReader::scan_range_secrets`.
* **Modify `crates/srx-vcs/src/gix_reader.rs`:** Implement chunked `64 KiB` / `4 KiB` overlap scans with `LinearSecretMatcher` and `AtomicU64` counters.
* **Modify `crates/srx-vcs/src/gix_reader.rs`:** Stream `git cat-file --batch` stdout through `HardenedGitRunner` with timeout kill at `max_wall_ms`.
* **Modify `crates/srx-verify/src/lanes.rs`:** Call `srx_sys::enforce_sqlite_sidecar_custody_0600` in `SqliteVerifyCache::open` before and after WAL setup.
* **Modify `crates/srx-verify/src/sarif.rs`:** Add `RawSarifTool`, `RawSarifDriver`, `SHARBH_SARIF_PREDICATE_V1`, `SarifAttestationPredicate`, and `SarifAttestationProof`.
* **Modify `crates/srx-verify/src/sarif.rs`:** Update `ingest_sarif_bytes` to call `parse_json_no_duplicate_keys`, verify pinned `TrustRoot`, and check `SqliteNonceReplayStore`.
* **Modify `crates/srx-verify/src/lib.rs` and `main.rs`:** Update re-exports and `run_cli_sarif` (`--attestation`, `--tree-oid`, `--trust-root`, `--replay-db`, `--now-ns`).
* **Modify `crates/srx-wasm/src/module.rs`:** In `ParsedWasmModule::parse`, replace `_ => {}` with `Err(WasmError::InvalidModule(format!("unsupported wasm section id {section_id}")))`.
* **Modify `crates/srx-wasm/src/module.rs`:** Cap Section `0` (`16` count, `64 KiB` payload). Reject exports with `desc != 0x00` and duplicate names.
* **Modify `crates/srx-wasm/src/main.rs`:** Add `--validate-module <path> --json` and `--self-test --json`.

### Phase 4 — Gate CLI, Diagnostics, Liveness Cache, and Rules

* **Modify `crates/srx/Cargo.toml`:** Add `srx-vcs = { workspace = true }`.
* **Modify `crates/srxd/src/lib.rs`:** Route `CMD_AUDIT_ENVELOPE` (`0x0315`) payloads into `audit_outbox` for `drain_outbox`. Reject `"srx_assure_v1"` above `8 KiB`.
* **Modify `crates/srxd/src/lib.rs`:** Add `srxd`-resident liveness cache (`MAX_LIVENESS_CACHE_ENTRIES = 64`). Scope `CMD_VERIFY_SELF_TEST` to `SRX-ASSURE-06`.
* **Modify `crates/srx/src/workers.rs`:** Add `VerifyAction::Gate`, `VerifyGateReport`, in-process `srx-vcs`/`srx-verify`, and `srx-wasm` subprocess call.
* **Modify `crates/srx/src/workers.rs`:** Write `AuditProofBundleV1` (`HubDsseEnvelope`) on `--bundle-out`. Return exit `0`, `75`, `1`, or `2`.
* **Modify `crates/srx/src/diag.rs`:** Add `AssuranceExecutionMode`, `DoctorAssuranceSummary`, and `collect_assurance_doctor_summary`. Keep `DiagBundleV1` unchanged.
* **Modify `crates/srx/src/main.rs`:** Add `--assurance` flag to `CoreCommands::Doctor`.
* **Modify `.agents/rules/sharbh.md`:** Record `seven`-control `SRX-ASSURE` posture rule. Run `cargo xtask flow agents render`.

### Landed Commits and Wing Rollout

| Repo | Phase / Scope | Commit |
| :--- | :--- | :--- |
| `Tantrh/sharbh` | Phase 1: `SRX-ASSURE-03`, `08` wire and custody | `800c6a21` |
| `Tantrh/sharbh` | Phase 2: `SRX-ASSURE-01`, `02` ingress and framing | `0981e437` |
| `Tantrh/sharbh` | Phase 3: `SRX-ASSURE-05`, `06`, `07` VCS, SARIF, and Wasm | `496b4c5b` |
| `Tantrh/sharbh` | Phase 4: `SRX-ASSURE-08` `srxd` cache, gate CLI, and rules | `68360f0c` |
| `Tantrh/shulni` | `S1` (`01, 03`), `S2` (`02, 05`), `S3` (`04, 06`) | `80f5d3d8`, `9c2ff144`, `f26cc743` |
| `Tantrh/shulni` | Parity: `sn-verify` `in-toto Statement/v1` DSSE schema | `c87ec2e0` |
| `Tantrh/prangri` | `P1` (`03, 06`), `P2` (`01, 02`), `P3` (`04, 05`) | `36f9e60b`, `1d3dfc3a`, `c575b25f` |
| `Tantrh/mandrh` | `M1` (`04, 05`), `M2` (`02, 03`), `M3` (`01, 06`) | `6a6807a7`, `eb43f167`, `c7922a5b` |
| `Tantrh/mandrh` | Maintenance: `0x0007` `7 B` TLV header and `8`-binary lockfile | `d0b545f3` |

## Verification Plan

| Phase | Crate / File | Test Name | Assertion |
| :--- | :--- | :--- | :--- |
| 1 | `srxd/src/lib.rs` | `capflags_assurance_v1_in_daemon_caps` | `ASSURANCE_V1 == 1 << 49`; present in `DaemonRuntime::DAEMON_SUPPORTED_CAPS`. |
| 1 | `srx-proto/src/version.rs` | `ext_tag_disjoint_across_version_and_codec` | Unique IDs across `0x0001..=0x0008` and `0x0010..=0x0013`. |
| 1 | `srx-proto/src/surfaces.rs` | `card_digest_v1_compat_without_assurance_cap` | Omits `0x0008`; digest matches legacy `v1`. |
| 1 | `srx-proto/src/surfaces.rs` | `card_digest_binds_0x0008_with_assurance_cap` | Label change alters digest; rejects unexpected or missing `0x0008`. |
| 1 | `srx-proto/src/surfaces.rs` | `assurance_card_ext_rejects_bad_label_or_ver` | Rejects `schema_ver != 1`, `> 128 B`, `0x7F`, `\n`, and BiDi. |
| 1 | `srx-sys/src/fs.rs` | `sidecar_custody_rejects_symlink_and_fixes_0644` | Rejects `-wal`/`-shm` symlinks; clamps `0644` file to `0600`. |
| 1 | `srx-store/src/audit_db.rs` | `audit_rejects_oversized_assurance_ext` | Rejects `"srx_assure_v1"` above `8 KiB` with `KernelError::Storage`. |
| 1 | `srx-kit/src/assurance.rs` | `kit_assurance_builds_without_editor_feature` | Compiles on `wasm32` with `--no-default-features`. |
| 2 | `srx-policy/src/json_guard.rs` | `json_guard_rejects_nested_dup_and_deep_obj` | Rejects nested duplicate keys and depth `> 64`. |
| 2 | `srx-agent/src/ingress.rs` | `ingress_rejects_caps_escaped_bidi_and_key_zwj` | Rejects `> 256 KiB`, `\u202E`, `U+E0001`, and ZWJ in keys. |
| 2 | `srx-agent/src/ingress.rs` | `ingress_allows_indic_zwj_and_vs16_in_content` | Allows `U+200D` and `U+FE0F` inside `CONTENT_VALUE_KEYS` values. |
| 2 | `srx-agent/src/loop_exec.rs` | `loop_exec_emits_audit_on_ingress_denial` | Blocks before `evaluate_tool_policy`; emits `"srx_assure_v1"`. |
| 2 | `srx-agent/src/framing.rs` | `framing_escapes_delimiter_and_strips_controls` | Escapes `SRX_UNTRUSTED_DATA_`; strips ANSI and BiDi; keeps `\n`. |
| 3 | `srx-vcs/src/gix_reader.rs` | `vcs_range_scan_catches_older_blob_and_overlap` | Detects secret deleted before `HEAD` and split across `64 KiB` edge. |
| 3 | `srx-vcs/src/gix_reader.rs` | `vcs_range_scan_returns_exhausted_on_all_caps` | Trips `ResourceExhausted` on commit, blob, byte, size, and time caps. |
| 3 | `srx-verify/src/sarif.rs` | `sarif_rejects_dup_key_replay_and_wrong_root` | Rejects duplicate JSON keys, reused nonce, wrong driver, or wrong OID. |
| 3 | `srx-verify/src/sarif.rs` | `sarif_caps_unsigned_report` | `attestation: None` yields `UnverifiedCandidate` and `UntrustedExternal`. |
| 3 | `srx-wasm/src/module.rs` | `wasm_rejects_non_allowlisted_sections_and_exports` | Rejects IDs `6, 8, 9, 11, 12, 13`, `desc != 0x00`, and duplicate names. |
| 3 | `srx-wasm/src/module.rs` | `wasm_caps_custom_sections` | Rejects `17` Section `0` blocks or `> 64 KiB` payload. |
| 4 | `srx/src/workers.rs` | `verify_gate_exit_codes_match_v_inv_04` | Returns `0` pass, `75` `ResourceExhausted`, `1` `DetectorInert` or hit. |
| 4 | `srx/src/workers.rs` | `verify_gate_bundle_verifies_offline` | `srx audit verify-bundle` accepts daemonless `--bundle-out` receipt. |
| 4 | `srxd/src/lib.rs` | `liveness_cache_hits_without_rerun` | Second query hits `srxd` cache without rerun of detector fixture. |
| 4 | `srx/src/diag.rs` | `doctor_assurance_json_reports_probe_fields` | Emits `landlock_abi`, `execution_mode`, and `liveness_cache_ok`. |

Run these workspace gates after implementation:

* Run `cargo xtask docs check` to verify headers, links, Mermaid syntax, and the `44`-crate cap.
* Run `cargo xtask gui wall` to verify `gpui-headless` and `gpui-native` dependency isolation.
* Run `cargo xtask validate --k-inv-15` and `cargo tree`. Confirm zero `srx-verify -> srx-vcs`, `srx-verify -> srx-oracle`, or `srx -> wasmtime` edges.
* Run `cargo xtask validate` to verify workspace invariants.
* Run `cargo xtask flow agents check` to verify zero rule drift after `.agents/rules/sharbh.md` edits.
* Run `cargo deny check` to verify `Apache-2.0` license allowlist compliance.
* Run `cargo test -p srx-proto -p srx-sys -p srx-policy -p srx-store -p srx-kit -p srx-agent -p srx-vcs -p srx-verify -p srx-wasm -p srxd -p srx`.
* Run `cargo check -p srx-kit --no-default-features --target wasm32-unknown-unknown`.

## Future Work

* **Memory Non-Amplification (`SRX-ASSURE-04`, implemented):** `srx-proto` adds `TrustRank` lattice helpers.
  `srx-store`, `srx-index`, and `srx-dream` enforce `min(prompt_input_ranks)` on `memory_facts`, `bot_memory_index`, `.srx/taste.md`, `CanonicalFact`, and `DreamJournalRecord` (`#[serde(default)]`) with no DDL bump.
  Live callers enforce the invariant in `srx-bots` (`run_look_around`, `run_memory_upkeep_checked`, CLI `--input-rank`, eval), `srx-agent` (`derive_memory_trust_rank`, `check_memory_write_non_amplifying`), and `srx-index` (`rebuild_from_canonical_checked`).
* **Cross-Repo `sn-verify` DSSE Parity (implemented):** `Tantrh/shulni` (`c87ec2e0`) emits `in-toto Statement/v1` JSON under `https://sharbh.dev/attestation/sarif/v1`.
  `srx-verify` verifies both SHA-256 (`algo: 2`) and SHA-1 (`algo: 1`) statements end to end.
* **Optional `CAS` Evidence Pins (implemented):** `srx verify gate --cas-dir` writes `BLAKE3` (`ContentDigest`) blobs (`0600`).
  `--state-dir` pins digests in `srx-kernel.db::cas_pins` under `ASSURANCE_EVIDENCE_CAS_OWNER_KIND` with no DDL bump.
  `AssuranceExtV1.evidence_cas_blake3` records the digest, and `srx audit verify-bundle --cas-dir` verifies every blob offline.
* **Wing Controls Landed:** `SN-ASSURE-01..06`, `PN-ASSURE-01..06`, and `MN-ASSURE-01..06` landed in each wing repository. Do not add Phase 0 `.srx/contracts/assurance_golden_vectors.yaml`.
  * `Shulni`: Default-strict `strict_caps = true` promotion (`33415444`) and `sn-verify` DSSE parity (`c87ec2e0`) landed. See [shulni/design/assurance.md](https://github.com/Tantrh/shulni/blob/main/design/assurance.md).
  * `Prangri`: `PN-ASSURE-01..06` and all workspace, `pn-site`, `pn-ffi`, and `cargo deny` gates verified (`425befa1`). See [prangri/design/assurance.md](https://github.com/Tantrh/prangri/blob/main/design/assurance.md).
  * `Mandrh`: `MN-ASSURE-01` `SPDM 1.3` peripheral measurement verification (`093dba2a`) landed. See [mandrh/design/assurance.md](https://github.com/Tantrh/mandrh/blob/main/design/assurance.md).
* **Full `wasmparser` Validation (`SRX-ASSURE-07`, implemented):** `WasmParserValidator` wraps `wasmparser = "0.254.2"` behind `WasmModuleValidator` inside `ParsedWasmModule::parse`.
  It validates WebAssembly 1.0 bytecode, types, and stacks under all `SRX-ASSURE-07` section, custom, and export caps.
* **Companion Workspace and `Mandrh` Maintenance (completed):** Contiguous `ADR-0030..0034` numbering, `"mandrh"` allowlists, `KERNEL_SCHEMA_VERSION = 16`, `SpanBucket::IdentitySync`, and static hold env removal all landed on `origin/main`.

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`2111.00169v2`](https://arxiv.org/abs/2111.00169v2) | `threat` | [editor](../research/editor.md) | *Trojan Source* grounds BiDi, Tag, and Variation Selector rejection in `json_guard.rs` (`SRX-ASSURE-01`). |
| [`2510.19207v2`](https://arxiv.org/abs/2510.19207v2) | `adopt` | [security](../research/security.md) | *DataFilter* grounds untrusted-diff data frames on `Bucket N` prompts (`SRX-ASSURE-02`). |
| [`2606.04425v2`](https://arxiv.org/abs/2606.04425v2) | `threat` | [security](../research/security.md) | Stored prompt injection motivates memory non-amplification (`SRX-ASSURE-04`). |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | *Cedar* enforces canonicalized tool checks inside `NativeCedar` (`SRX-ASSURE-01`). |
| [`W2967772953`](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | *in-toto* grounds pinned `SARIF` attestations and offline `AuditProofBundleV1` checks (`SRX-ASSURE-06`, `08`). |
