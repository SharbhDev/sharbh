# Sharbh Code Mode v0.2.0 Design: Mutations, Encrypted Resume, Trace UI, and BYO MCP

* **Author:** Sarvex ☠ Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Accepted
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Date:** `2026-12-26`
* **Scope:** `v0.2.0` extensions to pure-Rust `srx-ptc` `Code Mode` (`FF-039`, [ADR-0029](../adr/0029-ptc.md), [ADR-0032](../adr/0032-codemode.md)): sequential in-script mutations with atomic local rollback, OS-keychain-backed AEAD `srx-ptc-ckpt-v1` resume on `CMD_PTC_RESUME` (`0x0331`), Client-plane operator controls (`0x033D`, `0x033E`), five-surface headless `srx-kit` trace UI, opt-in inbound BYO MCP (`srx mcp serve-ptc`), and local `llguidance` grammar guidance.
* **Cross-References:** [ADR-0029: Pure-Rust PTC](../adr/0029-ptc.md) | [ADR-0007: PTC and Extension Boundary](../adr/0007-sandbox.md) | [ADR-0015: Unified Plugin Ecosystem](../adr/0015-plugin.md) | [PTC 0G Design](./ptc.md) | [Design Index](./README.md) | [Roadmap](./roadmap.md) | [Proto Spec](../specs/proto.md) | [Sandbox Spec](../specs/sandbox.md) | [Agent Spec](../specs/agent.md) | [Surfaces Spec](../specs/surfaces.md)

---

## Overview

[ADR-0029](../adr/0029-ptc.md) ships read-only `srx-ptc` `Code Mode` inside `v0.1.0` Checkpoint `0G` (`FF-039`). That release stays inside the frozen `44`-crate `Track A` cap and proves `92.9%`–`98.4%` token cuts in `cargo xtask bench codemode`.

This document defines the four `v0.2.0` extensions deferred as `NG-1` through `NG-4` in [ptc.md](./ptc.md):

1. **Sequential mutations (`NG-1`):** Run local write tools and pinned mutating MCP tools inside `srx-ptc` with per-step `CAS` pre-image rollback.
2. **Encrypted resume (`NG-2`):** Seal suspended VM state (`srx-ptc-ckpt-v1`) in `CAS` so approvals survive `srxd` restarts via `CMD_PTC_RESUME` (`0x0331`).
3. **Five-surface trace UI (`NG-3`):** Ship a headless `srx-kit` `PtcTraceViewModel` integrated with `ApprovalCard` and `UndoToast` while keeping `TvKiosk` read-only.
4. **BYO MCP and local grammar (`NG-4`):** Offer opt-in inbound MCP (`TrustRank::UntrustedExternal`) and syntax-only `llguidance` Lark CFG guidance for local models.

All four pillars keep zero new Cargo dependencies and stay inside the frozen `44`-crate `Track A` workspace (`ring`, `zeroize`, `getrandom`, `blake3`, `ed25519-dalek`, `llguidance`, `srx-kit`, and `srx-store` already exist in the workspace).

---

## Goals

* **G-1 (Safe multi-step writes):** Roll back every prior local file write automatically in reverse LIFO order if a mutating script fails, cancels, or hits policy deny.
* **G-2 (One-click undo):** Expose a `TurnRollbackHandle` behind `OverlayKind::UndoToast` so operators revert completed mutating scripts cleanly.
* **G-3 (Restart-safe approvals):** Suspend `srx-ptc` scripts across `srxd` restarts using AEAD `srx-ptc-ckpt-v1` sealed by an OS-keychain-backed master key (`24 h` TTL).
* **G-4 (Drift-proof resume):** Reject `CMD_PTC_RESUME` with `PTC_E011_CHECKPOINT_DRIFT` when `HEAD` or touched file digests change while suspended.
* **G-5 (Five-surface parity):** Drive Desktop, TUI, Web, Mobile/Tablet, and read-only TV views from one headless `srx-kit` `PtcTraceViewModel`.
* **G-6 (Fail-closed BYO MCP):** Keep inbound MCP disabled by default (`ptc.inbound_mcp_enabled = false`) and stamp every inbound request `TrustRank::UntrustedExternal`.
* **G-7 (Local syntax guidance):** Supply a static `ptc-js/v1` Lark grammar through `GrammarConstraint::Ebnf` for local `srx-llm` models without relying on grammar for security.

## Non-Goals

* **NG-V2-1:** No parallel mutating `Promise.all` waves. `Promise.all` stays strictly read-only (`PTC_E005_MIXED_PROMISE_ALL`).
* **NG-V2-2:** No automatic rollback of external side effects (`ActionRisk::ExternalMutation`). External mutations require explicit `ApprovalCard` acknowledgement with `non_reversible: true`.
* **NG-V2-3:** No mutating approvals or undo triggers on `TvKiosk` (`INV-SURF-10`).
* **NG-V2-4:** No `wasmtime >= 48.0.12` LTS AOT durable polyglot plugins in `v0.2.0` (staged for `v0.4.0`, `FF-172`).

## Resolved Decisions

| ID | Decision | Rationale |
| :--- | :--- | :--- |
| **RD-1** | Per-step `CAS` pre-image checkpoints with automatic LIFO rollback on abort or deny, plus `UndoToast` for completed runs. | Reuses `srx-agent::cas::CheckpointLedger` and `cas_pins` with zero in-memory overlay divergence. |
| **RD-2** | OS-keychain-backed 32-byte daemon seal key (`ring` `HKDF-SHA256` + `AES-256-GCM` per `exec_id` and `resume_seq`), `24 h` TTL, and `HEAD`/file drift check. | Survives `srxd` restarts without storing plaintext VM heaps or secrets on disk. |
| **RD-3** | Headless `srx-kit::ptc_trace::PtcTraceViewModel` using existing `OverlayKind::ApprovalCard` (`Esc`-blocked) and `UndoToast`; `TvKiosk` stays status-only. | Preserves `VER-SURF-27` and `INV-SURF-10` with zero duplicated UI state logic. |
| **RD-4** | Opt-in inbound BYO MCP stamped `TrustRank::UntrustedExternal` (read-only default) plus syntax-only `llguidance` Lark CFG via `GrammarConstraint::Ebnf`. | Protects against taint laundering and obeys [`2606.11817v3`](https://arxiv.org/abs/2606.11817v3). |

---

## Critical User Journeys (CUJs)

### CUJ 1: Multi-File Refactor With Mid-Script Deny and Automatic Rollback

* **Given:** An operator runs a `Build`-mode `ptc-js/v1` script that edits `a.rs`, edits `b.rs`, and then calls a protected path write on `.cargo/config.toml`.
* **When:** `srxd` captures `CAS` pre-images before `a.rs` and `b.rs`, then `Cedar` `AgentPolicyGate` returns `Forbid` on `.cargo/config.toml`.
* **Then:** `srxd` restores `b.rs` and `a.rs` atomically in reverse LIFO order, records `rolled_back_paths` in `srx-audit.db`, and returns `PtcScriptOutcome::PolicyBlocked` with zero partial edits on disk.

### CUJ 2: Suspended `ApprovalCard` Across `srxd` Restart and Drift Guard

* **Given:** A `ptc-js/v1` script reaches an `ActionRisk::ExternalMutation` MCP call that returns `PolicyVerdict::RequireApproval`.
* **When:** `srxd` seals `VmCheckpoint` as `srx-ptc-ckpt-v1`, writes it to `CAS`, pins it in `cas_pins`, inserts `ptc_checkpoints`, and restarts before the operator approves.
* **Then:** On `CMD_PTC_RESUME` (`0x0331`) with a signed `ApprovalReceipt`, `srxd` checks TTL, single-use nonce, `HEAD`, and touched-file digests, unseals the VM, completes the call, and unpins the checkpoint.

### CUJ 3: Five-Surface Trace Inspection and Opt-In BYO MCP

* **Given:** A developer inspects a completed mutating script on Desktop (`srx-ui`) and opens a shared web link (`srx-web`), while an external CLI calls `execute_code` over opt-in inbound MCP.
* **When:** The trace view expands one spilled step via `read_cas_span`, and the external CLI sends a mutating script without session opt-in.
* **Then:** Desktop renders the diff and `UndoToast`, Web renders read-only trace steps, TV displays only a status pill, and `srxd` rejects the external CLI write under `TrustRank::UntrustedExternal`.

---

## Technical Plan (Architecture)

```mermaid
flowchart LR
    Agent["srx-agent or Opt-In BYO MCP"] -->|"CMD_PTC_RUN / CMD_PTC_RESUME"| Daemon["srxd PTC Supervisor"]
    Daemon --> Gate["Cedar AgentPolicyGate + Origin Taint"]
    Daemon --> Jail["3-OS srx-jail: srx-wasm --worker-ptc"]
    Daemon -->|"Pre-image + LIFO rollback"| Fs["Workspace + srx-sys"]
    Daemon -->|"HKDF + AES-256-GCM"| Cas["CAS + ptc_checkpoints (v11)"]
    Daemon -->|"ApprovalCard / UndoToast / Trace"| Kit["srx-kit PtcTraceViewModel (5 Surfaces)"]
```

### 1. Sequential Mutating Scripts and Atomic Local Rollback (`NG-1`)

* **Sequential rule:** Mutating tools (`write_file`, `edit_file`, `apply_patch`, and pinned mutating MCP tools) run only in `AgentMode::Build` or `AgentMode::General`. `Promise.all` keeps rejecting any call with `action_risk != ActionRisk::ReadOnly` using `PTC_E005_MIXED_PROMISE_ALL`.
* **Pre-image capture:** Before each local file mutation, `srxd` reads the regular non-symlink target (or records an `absent` sentinel for new files), stores raw bytes in `CAS`, and inserts a `cas_pins` row with `owner_kind = "ptc_preimage"`.
* **Automatic LIFO rollback:** If any later step returns `PolicyBlocked`, `Failed`, `BudgetExceeded`, or `Cancelled`, `srxd` restores modified files and removes created files in reverse execution order using `srx-sys` atomic non-symlink writes. `srxd` emits `rolled_back_paths`, pre-digests, and post-digests in `PtcExecutionTrace` and `srx-audit.db`.
* **External mutations:** Calls with `ActionRisk::ExternalMutation` cannot roll back locally. `AgentPolicyGate` returns `RequireApproval` with `non_reversible: true` so the operator approves explicitly before dispatch.
* **Completed-run undo:** On clean completion with `>= 1` local mutation, `srxd` returns a `TurnRollbackHandle` and retains `ptc_preimage` pins until `OverlayKind::UndoToast` expires or the operator invokes rollback.

### 2. Encrypted `CAS` Suspend and Resume (`srx-ptc-ckpt-v1`, `CMD_PTC_RESUME`, `NG-2`)

* **Capability flag:** Allocate `CapFlags::PTC_V2 = 1 << 33` in `crates/srx-proto/src/version.rs` after `OUTLINER_GRAPH_V1` (`1 << 32`). Activate reserved opcode `CMD_PTC_RESUME` (`0x0331`). Add Client-plane opcodes `CMD_PTC_ROLLBACK` (`0x033D`) and `CMD_PTC_READ_SPAN` (`0x033E`, `32 KiB` span cap).
* **VM snapshot (`crates/srx-wasm/src/ptc/checkpoint.rs`):** Serialize explicit-stack `Vm` fields (`ip`, `stack`, `scopes`, `plan_slots`, `frames`, `loops`, `iters`, `tries`, `pc_taint`, `control_latch`, `heap`, `fuel`, `active_bindings`, `host_calls_used`, `batch_id`, `try_catches_used`, `global_min_trust`, `completed_calls`, `log_buf`) with `postcard` plus `script_sha256` and `BLAKE3` `pending_call_hash`. Cap plaintext snapshot size at `15 MiB` (`PTC_MAX_CHECKPOINT_BYTES`).
* **AEAD envelope and key custody:** Store one 32-byte daemon seal key in the OS Keychain (macOS Keychain, Linux `oo7`, or Windows Credential Manager) through the existing broker keyring seam. Load it into `zeroize`-wrapped daemon memory. Derive a per-resume key with `ring::hkdf::HKDF_SHA256` (salt `b"srx:ptc:ckpt:v1"`, info `session_id || exec_id || resume_seq`). Seal with `ring::aead::AES_256_GCM` and AAD `session_id || exec_id || resume_seq || script_sha256 || workspace_head_oid || pending_call_hash || expires_ns`.
* **Storage migration (`KERNEL_V11_DDL` in `crates/srx-store/src/ddl.rs`):** Add one `STRICT` table `ptc_checkpoints` after `KERNEL_V10_USER_VERSION`:

```sql
CREATE TABLE ptc_checkpoints (
    checkpoint_id BLOB PRIMARY KEY CHECK (length(checkpoint_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    exec_id INTEGER NOT NULL CHECK (exec_id >= 0),
    resume_seq INTEGER NOT NULL CHECK (resume_seq >= 0),
    cas_digest BLOB NOT NULL CHECK (length(cas_digest) = 32),
    script_sha256 BLOB NOT NULL CHECK (length(script_sha256) = 32),
    workspace_head_oid BLOB NOT NULL CHECK (length(workspace_head_oid) = 32),
    touched_files_digest BLOB NOT NULL CHECK (length(touched_files_digest) = 32),
    approval_nonce BLOB NOT NULL CHECK (length(approval_nonce) = 32),
    expires_ns INTEGER NOT NULL,
    consumed_ns INTEGER NULL
) STRICT;
```

* **Resume flow:**

```mermaid
flowchart TD
    Req["CMD_PTC_RESUME (0x0331)"] --> Ttl{"TTL within 24h and unconsumed?"}
    Ttl -->|"No"| Deny["Reject: PTC_E011 or NonceReplayed"]
    Ttl -->|"Yes"| Receipt{"Valid ApprovalReceipt or DeclassificationReceipt?"}
    Receipt -->|"No"| Deny
    Receipt -->|"Yes"| Drift{"HEAD and touched file digests match?"}
    Drift -->|"No"| DriftErr["Reject: PTC_E011_CHECKPOINT_DRIFT"]
    Drift -->|"Yes"| Unseal["HKDF + AES-256-GCM decrypt + zeroize"]
    Unseal --> Run["Spawn jailed srx-wasm --worker-ptc --resume"]
    Run --> Done["Complete or re-suspend; unpin on terminal state"]
```

* **Revocation cleanup:** `Supervisor::on_crl_revoke` marks active checkpoints for the revoked session expired and drops their `cas_pins` entries.

### 3. Five-Surface Headless Trace UI (`srx-kit`, `NG-3`)

* **View model (`crates/srx-kit/src/ptc_trace.rs`):** Define `PtcTraceViewModel`, `PtcStepRow`, `PtcApprovalBanner`, and `PtcRollbackAction`. Strip ANSI, OSC, control, and bidi characters before secret redaction. Load spilled step bodies lazily through `CMD_PTC_READ_SPAN` (`0x033E`) so memory stays bounded.
* **Client-plane controls:** Expose `srx ptc <status|cancel|resume|rollback|read-span>` on `SocketPlane::Client`. Expose TUI `/ptc <status|approve|deny|undo|span|cancel>` over `DaemonBridge`. Expose Operator-only Web routes `/api/v1/ptc/*` and zero-JS `/workspace/daemon/ptc/{resume,rollback}` forms. Keep `CMD_PTC_RUN` (`0x0330`) strictly on `Worker | Admin`.
* **Surface mapping:**

| Surface | Trace View | Approval / Undo Surface | Safety Rule |
| :--- | :--- | :--- | :--- |
| **Desktop (`srx-ui`)** | Collapsible step timeline in `MainStage`; diff in `DiffDrawer` | Sealed `OverlayKind::ApprovalCard` and `OverlayKind::UndoToast` | `Esc` blocked on `ApprovalCard` (`VER-SURF-27`). |
| **TUI (`srx-tui`)** | Compact step tree | Keyboard `ApprovalCard` (`Alt+A` / `Shift+Esc`) and `UndoToast` bar | Shows `Origin` taint and `non_reversible` flag. |
| **Web (`srx-web`)** | Read-only trace inspector on `WEB_SHARE_READONLY_V1` | Local owner session only for interactive approval | Shared links expose zero mutation buttons. |
| **Mobile/Tablet (`srx-mobile`)** | Compact step cards | Biometric `ApprovalReceipt` on existing `ApprovalReady` lane | Uses `srx-mobile` frozen C-ABI tail frames. |
| **TV (`kiosk_tv = true`)** | `StatusBar` progress pill only | None | Read-only (`INV-SURF-10`); zero approval prompts. |

### 4. Opt-In Inbound BYO MCP and Local `llguidance` Grammar Guidance (`NG-4`)

* **Opt-in inbound BYO MCP:** Gate behind tighten-only `ptc.inbound_mcp_enabled = false` in `crates/srx-kernel/src/config.rs` and `srx mcp serve-ptc`. Use CRLF-safe bounded NDJSON framing and `srx_sys` confined reads (`64 KiB` cap). Strip control and bidi characters before `scrub_mcp_text`. Stamp every inbound call `TrustRank::UntrustedExternal`, restrict to `ActionRisk::ReadOnly` unless the operator grants explicit per-session write opt-in plus `ApprovalCard`, and record caller identity in `srx-audit.db`.
* **Local `llguidance` grammar guidance:** Add a compact static `ptc-js/v1` Lark grammar in `crates/srx-llm/src/ptc_grammar.lark` (with `try_stmt` parity and `try/finally` rejection). Pass it via existing `GrammarConstraint::Ebnf` into `crates/srx-llm/src/gguf_engine.rs` (`TopLevelGrammar::from_lark_or_grammar_list`) for `--features local-infer` models. Keep grammar strictly syntax-only to cut `PTC_E001` fallback turns; security stays enforced by `srx-ptc`, `srx-jail`, and `Cedar` `AgentPolicyGate` ([`2606.11817v3`](https://arxiv.org/abs/2606.11817v3)).
* **Seven-fixture benchmark receipts (`cargo xtask bench codemode --json`):** Verify `multi_edit_checkpoint` (`36,270 -> 2,074` tokens, `0.057` ratio, `8 -> 3` round trips) and `rollback_guard` (`23,680 -> 1,448` tokens, `0.061` ratio, `6 -> 2` round trips).

---

## SWOT Analysis

* **Strengths:** Reuses live `0G` `srx-ptc` VM, `ring`, `zeroize`, `cas_pins`, `approval_nonces`, `ApprovalCard`, `UndoToast`, and `llguidance` with zero new crates. Delivers restart-safe approvals and atomic local rollback inside `Track A`.
* **Weaknesses:** Adds `KERNEL_V11_DDL` migration and OS-keychain dependency for persistent resume. External non-local mutations cannot roll back automatically.
* **Opportunities:** Makes Sharbh the only local-first pure-Rust ADE with encrypted resumable `Code Mode` across five surfaces and opt-in BYO MCP.
* **Threats:** Keychain lockout or `HEAD` drift can invalidate suspended checkpoints. Inbound BYO MCP raises prompt-injection exposure if operators enable writes carelessly.

## STRIDE Threat Model

| Category | Threat | Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Forged `CMD_PTC_RESUME` or replayed `approval_nonce` | Require signed `ApprovalReceipt`, single-use `approval_nonces`, and `SocketPlane::Worker`/`Admin` peer auth. |
| **Tampering** | Modified `srx-ptc-ckpt-v1` blob or silent repo edits while suspended | Bind AAD to `script_sha256`, `workspace_head_oid`, `pending_call_hash`, and `expires_ns`; check touched-file digests (`PTC_E011_CHECKPOINT_DRIFT`). |
| **Repudiation** | Disputed partial edits after mid-script abort | Record `rolled_back_paths`, pre/post digests, and `ApprovalReceipt` digest in append-only `srx-audit.db`. |
| **Information Disclosure** | Plaintext secrets inside persisted VM heap checkpoint | Scrub before spill, encrypt with `AES-256-GCM` using OS-keychain key, zeroize key material, and expire after `24 h`. |
| **Denial of Service** | Checkpoint storage flood or zombie suspended runs | Cap active checkpoints per session, enforce `15 MiB` snapshot ceiling, `24 h` TTL reaper, and `on_crl_revoke` unpinning. |
| **Elevation of Privilege** | `TvKiosk` approval bypass or BYO MCP taint laundering | Keep TV read-only (`INV-SURF-10`); stamp inbound BYO MCP `TrustRank::UntrustedExternal` and keep writes off by default. |

## Competitive Positioning and TCO

| Capability | Sharbh `v0.2.0` (`srx-ptc`) | Node/Docker Code Mode | Unresumable JSON Loops |
| :--- | :--- | :--- | :--- |
| **Mutating rollback** | Automatic LIFO `CAS` + `UndoToast` | Manual or container reset | Partial edits remain on disk |
| **Restart-safe approvals** | `AES-256-GCM` `CAS` + drift guard | Rarely supported | Lost on process restart |
| **Five-surface trace UI** | Headless `srx-kit`, TV read-only | Logs or web-only | Flat tool message log |
| **Zero-dependency host** | Pure Rust (`44`-crate cap) | Node/Docker runtime overhead | N/A |

Lower TCO comes from keeping all state in existing SQLite + `CAS` storage with zero cloud checkpoint service or Docker daemon.

## Jobs-to-be-Done, Personas, and Switching Costs

* **Solo systems engineer:** Wants multi-file `ptc-js/v1` refactors with instant rollback on errors or `UndoToast`. Low switching cost because `0G` read-only scripts keep working unchanged.
* **Security-conscious team lead:** Wants restart-safe `ApprovalCard` gates, immutable audit trails, and `TvKiosk` read-only separation.
* **BYO CLI user:** Wants Claude Code, Codex, or Cursor to reuse Sharbh's sandboxed `execute_code` over opt-in local MCP with full `Cedar` checks.

## Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Likelihood | Mitigation |
| :--- | :--- | :--- | :--- |
| Rollback fails due to externally modified file during run | High | Low | Verify post-digest before LIFO restore; stop and report manual recovery paths in `PtcExecutionTrace`. |
| OS keychain unavailable during suspend | Medium | Medium | Fail closed before writing plaintext checkpoint; abort run and offer direct-tool fallback. |
| `HEAD` moves while checkpoint waits for approval | Medium | Medium | Reject `CMD_PTC_RESUME` with `PTC_E011_CHECKPOINT_DRIFT`; unpin stale blob cleanly. |
| `llguidance` grammar drifts from `ptc-js/v1` parser | Low | Medium | Run shared corpus parity test asserting every valid `0G` fixture parses under `ptc_grammar.lark`. |
| Inbound BYO MCP leaks workspace secret | High | Low | Enforce `srx_sys::workspace_ro`, `AgentPolicyGate`, `TrustRank::UntrustedExternal`, and full-payload redaction. |

## Go-to-Market (GTM) Strategy

* **Default posture:** Keep `ptc.inbound_mcp_enabled = false` and `Build`/`General`-only mutations explicit in `v0.2.0`. Read-only `0G` stays enabled by default.
* **Proof artifact:** Ship reproducible `v0.2.0` crash-restart, drift-reject, LIFO-rollback, and `llguidance` parse-rate reduction receipts in CI.
* **Adoption path:** Enable mutating scripts first inside `srx-ui` and `srx-tui` with visible `UndoToast`, then open opt-in BYO MCP for external CLI users.

---

## Research Evidence Base

| Paper | Relation | Domain | Grounding in This Design |
| :--- | :--- | :--- | :--- |
| [`2402.01030v4`](https://arxiv.org/abs/2402.01030v4) | `adopt` | [agents](../research/agents.md) | CodeAct motivates scriptable multi-step actions with compact summaries. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | CaMeL grounds `Origin` taint isolation across mutating scripts and resume. |
| [`2609.08371v1`](https://arxiv.org/abs/2609.08371v1) | `adopt` | [security](../research/security.md) | Scoped capabilities back single-use `ApprovalReceipt` and BYO MCP bounds. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | Cedar enforces fail-closed `RequireApproval` and `Forbid` rules. |
| [`2403.19708v3`](https://arxiv.org/abs/2403.19708v3) | `adopt` | [decoding](../research/decoding.md) | CachedAttention supports keeping the `9`-tool `Zone 0` prefix unchanged. |
| [`2606.11817v3`](https://arxiv.org/abs/2606.11817v3) | `threat` | [decoding](../research/decoding.md) | Grammar guidance improves syntax only and never substitutes for policy checks. |
| [`2611.29546v1`](https://arxiv.org/abs/2611.29546v1) | `threat` | [terminal](../research/terminal.md) | ParseGap drives parity tests between `ptc_grammar.lark` and `ptc-js/v1`. |
| [`2603.02277v3`](https://arxiv.org/abs/2603.02277v3) | `threat` | [security](../research/security.md) | Sandbox escape threats back jailed `--resume` workers and CRL revocation. |

---

## Detailed Implementation Plan

1. **Phase 1 — Protocol, Schema, and Policy (`srx-proto`, `srx-store`, `srx-policy`, `srx-kernel`):**
   * Add `CapFlags::PTC_V2 = 1 << 33`, `PtcResumeReq`, `TurnRollbackHandle`, `PtcDiagCode::E011CheckpointDrift`, and `PtcScriptOutcome::Suspended` behind `PTC_V2` negotiation in `crates/srx-proto/src/{version,ptc}.rs`.
   * Add `KERNEL_V11_DDL` `ptc_checkpoints` migration in `crates/srx-store/src/{ddl,kernel_db}.rs`.
   * Extend `PtcConfig` (`inbound_mcp_enabled = false`, `checkpoint_ttl_secs = 86_400`, `max_checkpoints_per_session`) in `crates/srx-kernel/src/config.rs`.
   * Enable sequential `ActionRisk::LocalReversible` / `ExternalMutation` evaluation when `ptc_readonly_only = false` in `crates/srx-policy/src/gate.rs`.
2. **Phase 2 — VM Checkpoints, AEAD Seal, and Atomic Rollback (`srx-wasm`, `srxd`):**
   * Create `crates/srx-wasm/src/ptc/checkpoint.rs` with bounded `postcard` serialization and `--resume` CLI mode.
   * Implement OS-keychain `HKDF-SHA256` + `AES-256-GCM` seal/unseal, TTL reaper, `HEAD`/file drift checks, and LIFO `CAS` pre-image rollback inside `crates/srxd/src/ptc.rs`.
   * Activate `CMD_PTC_RESUME` (`0x0331`) in `crates/srxd/src/server.rs` and clear checkpoints in `Supervisor::on_crl_revoke`.
3. **Phase 3 — Five-Surface Trace UI (`srx-kit`, `srx-ui`, `srx-tui`, `srx-web`, `srx-mobile`):**
   * Create `crates/srx-kit/src/ptc_trace.rs` (`PtcTraceViewModel`, `PtcStepRow`, `PtcApprovalBanner`, `PtcRollbackAction`).
   * Wire Desktop, TUI, read-only Web share, Mobile `ApprovalReady`, and read-only TV `StatusBar` pill (`INV-SURF-10`).
4. **Phase 4 — Opt-In BYO MCP, Local Grammar, Tests, and `ADR-0032`:**
   * Add opt-in inbound MCP server adapter (`srx mcp serve-ptc`) that stamps `TrustRank::UntrustedExternal`.
   * Add `crates/srx-llm/src/ptc_grammar.lark` wired via `GrammarConstraint::Ebnf` (`--features local-infer`) plus parser parity test.
   * Add crash-restart resume, nonce replay, drift reject, LIFO rollback, `UndoToast`, Client-plane IPC, and TV read-only tests.
   * Accept [ADR-0032](../adr/0032-codemode.md) and sync specs and `features/freeze.md`.
