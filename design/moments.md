# Sharbh Experiential Product Moments and 10-Minute Launch Demo

* **Author:** Sarvex ☠ Jatasra (@sarvex) <sarvex.jatasra@gmail.com>
* **Version:** `0.0.1`
* **Status:** Draft (Non-Normative Experiential Moments Map)
* **Date:** `2027-01-02`
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [HAVO Umbrella](./havo.md) | [Containment Demo](./demo.md) | [Go-to-Market](./gtm.md) | [Reproducers (RFC-C1)](./repro.md) | [Runtime Twins (RFC-C2)](./twin.md) | [Envelopes (RFC-H2)](./envelopes.md) | [Grounding](./grounding.md) | [Prangri XR Peer RFC](https://github.com/Tantrh/prangri/blob/main/design/xr.md) | [ADR-0007](../adr/0007-sandbox.md) | [ADR-0009](../adr/0009-shulini.md) | [ADR-0020](../adr/0020-commercial.md) | [ADR-0034](../adr/0034-rings.md) | [ADR-0040](../adr/0040-convergence.md) | [ADR-0054](../adr/0054-rewrite.md) | [Core Principles](../principles/README.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary

| Term | Definition |
| :--- | :--- |
| `Blueprint` | A `DSSE`-signed declarative `.srx/blueprint.yaml` bundle that defines an offline starter app with zero vendored executable code. |
| `Invisible-Delta Card` | A fixed four-pill plain-English summary (`Security`, `Data`, `Accessibility`, `Cost`) displayed beside live variant previews. |
| `Layer 0 Plain-English UX` | Default UI and CLI copy that omits internal codes and routes technical metadata into a `Technical details` drawer. |
| `ReplayHarnessContract` | Mandatory pre-replay checklist covering virtual clocks, PII scrubbing, egress cassette stubs, `2 GiB` ring caps, and stub badges. |
| `SANDBOX CUTOVER` | Stage-safe Blueprint activation that uses local mock payment and DNS endpoints behind a real biometric `ApprovalReceipt`. |
| `TimelineKeyframe` | An immutable CAS snapshot record (`<= 64` per run) storing turn sequence, state digest, diff hash, PNG hash, and span summary. |
| `WorktreePreview` | A laptop UI comparison slot backed by a CoW worktree, supervised dev server, and SQLite checkpoint (`0` RAM when stopped). |
| `Zone 0 Host Chrome` | Native compositor framing owned by `srx-ui` or `srx-kit` that displays unspoofable provenance badges outside guest DOM. |

---

## Overview

This document is the non-normative map for nine experiential product moments and a ten-minute launch demo. They sit on top of the landed 18-capability **Sharbh Vyuha / HAVO** engine across `Tantrh/sharbh`, `Tantrh/prangri`, `Tantrh/shulni`, `Tantrh/mandrh`, and one-way consumer `Tantrh/sharbh-enterprise`.

> **Non-Normative Rule:** This document defines zero `CREATE TABLE` DDL, allocates zero `CapFlags` bits, assigns zero `rpc_kind` opcodes, and proposes zero new Track A crates. Narrow delta sub-RFCs (after `design/grounding.md` lands `KERNEL_V28_DDL`) own all normative wire and storage contracts.

### Live Baseline

* **Workspace members:** `46` current Track A crates (`44` converged target per [ADR-0040](../adr/0040-convergence.md)).
* **Daemon budget:** `L0` `srxd` targets `< 50 MiB` idle RSS with zero upward crate dependencies ([ADR-0034](../adr/0034-rings.md)).
* **Storage:** `srx-audit.db` stays frozen at `user_version = 1`. `srx-kernel.db` stands at `KERNEL_V27_DDL` (`105` `STRICT` tables).
* **Wire budget:** `CapFlags` uses `52/64` bits (`1 << 0..=1 << 51`). New capabilities negotiate through UTF-8 tokens in `EXT_TAG_CAP_EXT_V2 = 0x0009`.

### Locked Alignment Decisions

1. **Moment 7 and launch demo spine:** Keep narrowed offline-first Blueprint Moment 7 (`SANDBOX CUTOVER`) paired with the zero-leak containment check (`srx demo --live`).
2. **Moment 5 overnight policy:** Restrict Track A strictly to hermetic shadow-twin runs (`0%` live traffic overnight; biometric `ApprovalReceipt` required to promote). Reserve opt-in `<= 5%` canary execution for enterprise and cluster deployments.
3. **Moment 2 laptop strategy:** Ship honest two-way `WorktreePreview` A/B on `16 GiB` laptops (`0` RAM stopped, `< 2 s` cold restart) plus Tier-A/B merge. Reserve five live VM twins for `>= 32 GiB` Linux `Mandrh`.

---

## The Problem

Sharbh owns verified low-level primitives for sandboxes, checkpoints, policies, and proof receipts. Users still lack simple, live product flows that turn those primitives into daily decisions.

Seven Goldfish audits exposed three blockers that invalidate a naive implementation:

1. **Five stubbed or shell primitives:** Passing unit tests mask unimplemented paths. `Tier1RuntimeTwinProvider` always returns `Err`. `srxd/src/repro.rs` hashes CAS blobs without running `srx-verify`. `LoopbackPreviewProxy` lacks an inbound HTTP or WebSocket server. `OfflineParakeetPipeline` and `srx-onnx` ship deterministic stubs without `ort`. `execute_hyperplan_worker` returns one static task with no LLM call. In addition, `srx-design` is read-only, `srxd/src/xr.rs` emits one hardcoded node (`edges: Vec::new()`), and `srx-wasm` omits `component-model`.
2. **Hard hardware and CSP walls:** `16 GiB` laptops spend roughly `11.5 GiB` on the OS, `srxd`, and Tier A/B local models. macOS and Windows lack CRIU VM hibernate or wake, and `MAX_CONCURRENT_LAPTOP_TWINS` equals `1`. Default `srx-web` routes enforce `DOCUMENT_CSP` (`script-src 'none'`, `0 B JS`), blocking client-side JS scrubbers and drag overlays.
3. **Policy and trust boundaries (`P-03`, `P-04`, `P-05`):** Live overnight production canaries in Track A cannot bind pre-signed digests to ungenerated code. Covert meeting capture and chat auto-posting violate consent rules and `EffectClass::NonReversible`. Hiding diffs behind live previews conceals auth, schema, accessibility, and cost regressions.

---

## Goals

* **Map all nine moments safely:** Route every moment to one owning repo, phase, lazy worker, and delta sub-RFC without duplicating existing ledgers.
* **Eliminate stub theater:** Emit explicit `execution_mode` (`Live | Stubbed | Unavailable`) metrics and fail closed in `srx doctor` when a demo or promotion path hits a stub.
* **Preserve frozen Track A walls:** Spend `0` primary `CapFlags` bits, keep `srx-audit.db` frozen at `v1`, keep `srxd` free of upward deps under `50 MiB` RSS, and preserve `0 B JS` `srx-web`.
* **Keep Track A isolated from siblings:** Maintain zero `./prangri/` or `./shulni/` Cargo edges in Track A ([ADR-0009](../adr/0009-shulini.md)) and zero entitlement code ([ADR-0020](../adr/0020-commercial.md)).
* **Ship a reproducible launch demo:** Run `srx launch` (disjoint from `srx demo` in [demo.md](./demo.md)) offline in `<= 480 s` across `10/10` headless CI runs with zero `--demo-mode` bypasses in `L0`–`L2`.
* **Enforce plain-English default UX:** Hide internal protocol names and hex codes behind an expandable `Technical details` drawer.

---

## Non-Goals

* Native macOS or Windows CRIU memory hibernate or wake for microVMs.
* Autonomous overnight production code writes or live traffic mutations in Track A without human ratification.
* Covert meeting recording, biometric voiceprint speaker identification, or automatic posting to shared chat rooms.
* Provenance badges injected into untrusted guest HTML DOM.
* Arbitrary framework-specific HMR shims inside Track A.
* Live third-party DNS, ACME, or Stripe KYC transactions on stage Wi-Fi during the launch demo.
* Multi-tenant `WASI 0.3` registries or billing meters inside `Tantrh/sharbh` ([ADR-0020](../adr/0020-commercial.md)).
* `OpenXR` or 3D renderer SDK linkage inside Track A (`P-06 §4`).

---

## Open Questions

* **`OQ-M1` (Reference Blueprint stack):** Which single instrumented starter stack serves as the Phase 1 `< 2.0 s` p95 HMR benchmark fixture?
* **`OQ-M2` (`KERNEL_V29` sequencing):** Confirm exact forward-only migration numbering after [grounding.md](./grounding.md) lands `KERNEL_V28_DDL`.
* **`OQ-M3` (`ort` license and pin):** Verify `srx-onnx` `ort` dependency license clearance and binary size ceiling before Phase 2 Moment 6 starts.
* **`OQ-M4` (`./prangri` submodule sync):** Schedule submodule pointer advance to `Tantrh/prangri` `00527b2b` (`ADR-0021`) so local `sharbh` references match `origin/main`.

---

## Critical User Journeys (CUJs)

### CUJ 1: 10-Minute Launch Demo Spine (`srx launch`)

* **Given:** A laptop runs offline (`AirgapLocal`) with a warm local model, pre-staged `Blueprint`, and one genuine prior-night `srx-dream` receipt.
* **When:** The presenter executes `srx launch`, verifies zero-leak containment via `srx demo --live`, scaffolds the Blueprint under `SANDBOX CUTOVER`, injects a seeded fault, scrubs Moment 3, compares two Moment 2 variants, and inspects Moment 5.
* **Then:** All three acts finish in `<= 465 s` active time (`<= 480 s` CI gate). `srx verify receipt` confirms the prior-night provenance banner. Every cutover step requires a signed `ApprovalReceipt`. Any act recovers in `< 5 s` from its `HolisticCheckpoint`.

### CUJ 2: Live Visual Edit with Zone 0 Proof Badge (Moment 1)

* **Given:** An operator opens an instrumented Blueprint preview inside `srx-ui` routed through out-of-process `srx-proxy`.
* **When:** The operator selects an element and requests a layout, style, or persisted-state edit.
* **Then:** `srx-design` emits a `HashAnchoredEdit` in a CoW worktree. `VerifyLane 0` runs in `< 200 ms`, `srx-proxy` swaps routes atomically, and Zone 0 host chrome displays the unverified badge outside guest DOM. Promotion stays locked until `VerifyLane 1` passes.

### CUJ 3: Laptop Two-Way `WorktreePreview` A/B and Merge (Moment 2)

* **Given:** An operator requests two candidate designs on a `16 GiB` laptop (`MAX_CONCURRENT_LAPTOP_TWINS = 1` reserved for proof VMs).
* **When:** The operator tries both live `WorktreePreview` tabs, inspects the four-pill Invisible-Delta Card and fault lenses, and selects `"A + flow from C"`.
* **Then:** Disjoint symbol changes merge deterministically via Tier A in `< 3 s`. Overlapping changes trigger Tier-B bounded synthesis (`15–45 s`) and emit one unified `ReviewUnit` gated by `Lane 1` checks.

### CUJ 4: Deterministic Timeline Scrub and Causal Query (Moments 3 and 4)

* **Given:** A failed run captured `<= 64` `TimelineKeyframe` CAS frames under a verified `ReplayHarnessContract`.
* **When:** The operator drags the GPUI scrubber (or clicks discrete SSR frame links in `0 B JS` `srx-web`), forks frame `k`, and executes `srx why`.
* **Then:** The UI shows the Isolation Guarantee Banner (`0 live API calls, 0 emails, 0 charges`) and scrubs frames in `< 50 ms`. `srx why` joins telemetry, SCIP symbols, blame spans, and repro records, returning an explicit `Exogenous / Unreproducible Locally` verdict when regional or external faults caused the failure.

### CUJ 5: Overnight Shadow-Twin `MorningBriefing` Ratification (Moment 5)

* **Given:** Track A ran an overnight `srx-dream` cycle strictly inside hermetic shadow twins (`0%` live traffic) with a one-strike circuit breaker.
* **When:** The operator opens `MorningBriefing` on desktop or reads the `<= 2,600 B` mobile summary digest.
* **Then:** The briefing displays verified gains, rolled-back candidates, and provenance receipts in plain English. Zero code reaches live users until the operator signs `CMD_RATIFY_PROPOSAL_DECIDE` (`0x0DFE`).

---

## Technical Plan (Architecture)

### System Architecture Diagram

```mermaid
flowchart LR
    UI["srx-ui (GPUI + Zone 0 Chrome)"] --> DAEMON["srxd (L0, under 50 MiB, RpcLanes)"]
    WEB["srx-web (0 B JS SSR + CAS PNG)"] --> DAEMON
    CLI["srx CLI (srx launch / srx why)"] --> DAEMON
    DAEMON --> PROXY["srx-proxy (LoopbackPreviewProxy + BrokerSecretRef)"]
    DAEMON --> WORKERS["Lazy L2-L4 Workers (worker.sock)"]
    WORKERS --> W1["srx-verify + srx-design + srx-agent"]
    WORKERS --> W2["srx-index + srx-telemetry + srx-dream + srx-voice"]
    DAEMON -. "UDS RPC" .-> MANDRH["Tantrh/mandrh (Linux MicroVM Twins)"]
    DAEMON -. "PNXR v1 Peer" .-> PRANGRI["Tantrh/prangri (Post-Gfx-M2 OpenXR)"]
    WORKERS -. "Signed WASI 0.3" .-> SHULNI["Tantrh/shulni (Post-G10 .wasm)"]
    SHARBH_ENT["Tantrh/sharbh-enterprise (One-Way Consumer)"] -. "Consumes Apache-2.0" .-> DAEMON
```

### Nine-Moment Capability and Authority Crosswalk

This crosswalk reserves candidate identifiers for future narrow delta sub-RFCs. It allocates zero live opcodes or `CapFlags` bits. Primary `CapFlags` bits `0..=51` stay intact. All new capability negotiation uses `EXT_TAG_CAP_EXT_V2` (`0x0009`).

| Moment | Phase | Owning Repo / Sub-RFC | `EXT_TAG_CAP_EXT_V2` Token | Candidate `rpc_kind` Range | `srxd` Lane | Storage / `TableRewindClass` | Surface Contract |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Live Visual Edit** | Phase 1 | `sharbh` (`RFC-M1`) | `preview_hotswap_v1` | `0x0210..=0x0212` | `Sandbox` | Reuses `0x00EF`/`0x00F0`, `0x0008`; proxy in `srx-proxy` | `srx-ui` overlays + Zone 0 badge; `srx-web` static view |
| **2. Variants and Merge** | Phase 1 / 3 | `sharbh` + `mandrh` (`RFC-M2`) | `variant_matrix_v1` | `0x0C01..=0x0C04`, `0x0D9D..=0x0D9E` | `Review` / `Serial` / `Sandbox` | `variant_groups`, `variant_members` (`Rewindable`, `V29+`) | `srx-ui` split tabs + Invisible-Delta Card; `srx-web` SSR table |
| **3. Timeline Scrubber** | Phase 0 | `sharbh` (`RFC-M3`) | `timeline_scrub_v1` | `0x0413..=0x0415` | `Review` / `Sandbox` | `timeline_keyframes` (`Rewindable`, `V29+`); PNGs in CAS | `srx-ui` 60fps scrubber; `srx-web` discrete GET step links |
| **4. `CausalCorrelator`** | Phase 1 | `sharbh` (`RFC-M4`) | `causal_why_v1` | `0x0934` | `Review` | Read-only lazy join over `0x0DBE`, `0x0840..=0x084F`, `0x0934` | `srx why` CLI + `srx-ui`/`srx-web` cause chain card |
| **5. `MorningBriefing`** | Phase 0 | `sharbh` (`RFC-M5`) | `briefing_canary_v1` | `0x0BEA..=0x0BEB` | `Review` | `canary_rollout_epochs` (`NonRewindable`, `V29+`); reuses `0x0DFC`/`0x0DFE` | Desktop digest + `<= 2,600 B` mobile summary |
| **6. Meeting Listener** | Phase 2 | `sharbh` (`RFC-M6`) | `voice_meeting_v1` | `0x0A21..=0x0A23` | `Review` | `StageDraftOnly` in `roam`/`inbox_events`; zero speaker-ID | Private Personal Tray Only; opt-in push-to-capture |
| **7. Blueprint / Launch** | Phase 0 | `sharbh` (`RFC-M7`) | `blueprint_launch_v1` | `0x0C20..=0x0C23` | `Review` / `Serial` | `blueprint_scaffolds` (`Rewindable`), `launch_wizard_receipts` (`NonRewindable`) | `LaunchWizard` dry-run + signed `ApprovalReceipt` |
| **8. Per-Tenant SDK** | Phase 3 | `shulni` -> `srx-wasm` -> `sharbh-enterprise` | Quarantined post-`G10` | None in `sharbh` | N/A | Multi-tenant registry, KMS, and metering in `sharbh-enterprise` only | `srx:personalize@0.1.0` WIT boundary |
| **9. XR Traffic Edges** | Phase 2 / 3 | `sharbh` + `prangri` (`PNXR` v1) | `xr_peer_v1` (existing) | `0x0A33` (`SocketPlane::Worker`) | `Review` | Bounded ring with TTL + rate limit in `srxd/src/xr.rs` | External `Prangri` `OpenXR` peer post-`Gfx-M2` |

### Core Mechanism Specifications

#### Moment 1: Dual-Plane Visual Edit

* `srx-design` emits `HashAnchoredEdit` patches inside a CoW worktree instead of creating a new patcher.
* A pre-warmed `VerifyLane 0` check runs in `< 200 ms` before any preview pixel swaps.
* Out-of-process `srx-proxy` hosts the live inbound `.localhost` HTTP and WebSocket listener and swaps `branch_slug -> leased_port` atomically.
* `srx-ui` and `srx-kit` render `EXT_TAG_ASSURANCE_CARD` (`0x0008`) strictly in Zone 0 native host chrome, never inside untrusted guest HTML DOM.
* Promotion to main waits on async `VerifyLane 1`. Sub-`2 s` hot-swap applies strictly to instrumented Blueprint HMR, CSS tokens, and static assets. Compiled rebuilds display explicit async progress.

#### Moment 2: Tiered `WorktreePreview`, Invisible-Delta Card, and Two-Tier Merge

* **16 GiB laptops:** Keep `MAX_CONCURRENT_LAPTOP_TWINS = 1` for `RFC-C2` proof VMs. Run two UI candidates as `WorktreePreview` slots (CoW worktree, supervised dev server, SQLite checkpoint, `0` RAM when stopped, `< 2 s` cold restart). Label slots `WorktreePreview`, never `Tier1MicroVm`.
* **`>= 32 GiB` Linux `Mandrh`:** Keep `Mandrh` a policy-free primitive over `0x0D99..=0x0D9C` (`0x0D9D..=0x0D9F` are the only three free opcodes in `MANDRH_RANGE`). Run up to five live VM twins with shared frozen KV-prefix (`~0.8x` base plus deltas, `< 1.8x` total tokens) and Firecracker snapshot hibernate/wake. Enforce `VMGenID` and `PRNG` reseed on every wake.
* **Regression visibility:** Display a fixed four-pill **Invisible-Delta Card** (`Security`, `Data`, `Accessibility`, `Cost`), clickable **Experiential Fault-Injection Lenses** (race, a11y, CVD, chaos, rollback), and an on-demand code diff beside every preview.
* **Two-tier `"A + flow from C"` merge:**
  * **Tier A (`< 3 s`):** Deterministic reverse-SCIP symbol-disjoint cherry-pick via `srx-index` plus `Lane 0/1` check pass.
  * **Tier B (`15–45 s` async):** Bounded `srx-agent` conflict synthesis in a fresh CoW merge worktree over `LocalRefineryQueue`, emitting one unified `ReviewUnit` gated by `Lane 1` and counterfactual replay.

#### Moments 3 and 4: Deterministic Replay Scrubber and `CausalCorrelator`

* **`ReplayHarnessContract`:** Every replay run enforces virtual clocks, pre-tape PII/secret scrubbing, synthetic token remaps, hermetic egress cassette stubbing, a `2 GiB` ring cap, and visible `FidelityBadge::stubbed_boundaries`.
* **Isolation banner:** Display `0 live API calls, 0 emails, 0 charges` before any replay starts.
* **Keyframes and surfaces:** Store `<= 64` immutable `TimelineKeyframe` records per run in local CAS for `O(1)` lookup (`< 50 ms`). Run continuous dragging only in native GPUI `srx-ui`. Render discrete SSR GET step links and `img-src 'self'` CAS PNGs in `0 B JS` `srx-web`.
* **`CausalCorrelator` (`srx why`):** Run strictly inside `srx` CLI or lazy workers, never inside `srxd`. Join `(trace_id, commit_oid, symbol_id)` across `0x0DBE`, `0x0840..=0x084F`, `ai_blame_spans`, and `0x0934`. Emit an explicit **`Exogenous / Unreproducible Locally`** verdict bucket for carrier DNS, SMS DLT, UPI, or CDN failures.

#### Moment 5: Shadow-Twin `MorningBriefing` and Ratification

* Build `MorningBriefing` as a read-only projection over existing `havo_attention_rollups`, `delegated_envelopes`, `ratification_proposals`, `speculative_prebuilds`, `evolution_candidates`, and `inbox_events` (`ScheduledBrief`).
* Wire `scheduled_grants` to trigger overnight `srx-dream` runs in lazy workers.
* **Track A policy:** Run strictly in hermetic shadow twins (`0%` live traffic overnight) with a one-strike circuit breaker. Require human biometric `CMD_RATIFY_PROPOSAL_DECIDE` (`0x0DFE`) before any change reaches live users.
* **Enterprise and cluster policy:** Opt-in `<= 5%` live canary execution requires `ScheduledGrantV1`, `inv-envelope-1..5`, and `< 5 s` `Lane::Control` revoke (`0x0DFC`).
* **Mobile push:** Cap push notifications to compact summary digests (`<= 2,600 B`, `SRX_MOBILE_ABI_VERSION = 1`).

#### Moments 6, 7, 8, and 9: Deferred, Offline, Quarantined, and XR Seams

* **Moment 6 (Deferred Phase 2):** Require explicit opt-in OS loopback audio capture, `ort`-backed Parakeet STT, bounded `<= 30 s` zeroized PCM rings, and `TrustRank 0` audio tagging. Attribute speakers strictly from authenticated `AudioCallRoom` peer channels (`VoiceError::SpeakerIdBanned` stays permanent). Write drafts strictly to a **Private Personal Tray Only** (`VoiceActionVerdict::StageDraftOnly`).
* **Moment 7 (`Blueprint` and `LaunchWizard`):** Package Blueprints as `DSSE`-signed declarative `.srx/blueprint.yaml` bundles with zero vendored third-party executable code (`ADR-0054`) and zero `npm install` or `cargo fetch` in `AirgapLocal`. Wire `execute_hyperplan_worker` to `dispatch_intent`. Route external calls exclusively through `srx-proxy` (`BrokerSecretRef`) behind a dry-run diff and signed `ApprovalReceipt`.
* **Moment 8 (Three-way quarantine post-`G10`):** Keep `shulni` emitting tenant-agnostic `WASI 0.3` `.wasm` files. Keep `sharbh` `L4` `srx-wasm` (`component-model` feature enabled in Phase 3) on a single-workspace `Cedar`-gated host trait (`srx:personalize@0.1.0`). Place multi-tenant registries, KMS, and metering strictly inside one-way consumer `Tantrh/sharbh-enterprise`.
* **Moment 9 (`xr_peer_v1` and `Prangri`):** Keep `Tantrh/prangri` as the single wire authority for `PNXR` v1 locked via cross-repo golden hex vectors. Have lazy `srx-telemetry` push scrubbed snapshots (`<= 256` nodes, `<= 512` edges, `<= 64 KiB`, `PN-ASSURE-01..02` stripped) to `srxd/src/xr.rs` over `SocketPlane::Worker` (`0x0A33`), replacing the hardcoded dummy node. Harden `xr_staged_proposals` with TTL, per-peer rate limits, and optional `CMD_XR_INTENT_DECIDE` biometric resolution. Keep `OpenXR` and 3D layout strictly in external `Prangri` post-`Gfx-M2`.

#### 10-Minute Launch Demo Architecture (`srx launch`)

Register the launch flow under `journeys/` with zero `--demo-mode` bypasses in `L0`–`L2` and a dedicated `srx launch` subcommand (disjoint from `srx demo` in [demo.md](./demo.md)). Run 100% in `AirgapLocal` with a pre-act `HolisticCheckpoint` enabling `< 5 s` recovery:

| Act | Content | Active Budget | Gate / Provenance |
| :--- | :--- | :--- | :--- |
| **Act 1** | Live `srx demo --live` zero-leak check + Blueprint `SANDBOX CUTOVER` | `<= 135 s` | Real biometric `ApprovalReceipt` on mock DNS/Stripe |
| **Act 2** | Deterministic seeded break + Moment 3 scrub + Moment 2 two-way A/B and Tier-A merge | `<= 240 s` | `TimelineKeyframe` CAS + Invisible-Delta Card |
| **Act 3** | Authentic prior-night `srx-dream` `MorningBriefing` + live `0x0DFE` ratify | `<= 90 s` | Live `srx verify receipt` + non-removable `Replaying Signed Run` banner |

Total active time caps at `465 s`, leaving `135 s` narration buffer inside the `600 s` slot (`<= 480 s` CI gate).

---

## Non-Functional Requirements

### Security and Privacy

* Enforce `P-03`, `P-04`, and `P-05`: zero silent mutations, zero voice approvals, zero guest DOM badges, and zero LLM secret visibility (`BrokerSecretRef`).
* Enforce `VoiceError::SpeakerIdBanned` permanently and scrub all PII/secrets before writing `ReplayTapeV2` recordings.
* Keep Blueprints declarative and data-only (`ADR-0054`) and keep `Tantrh/sharbh` free of entitlement code (`ADR-0020`).

### Performance, Memory, and Token Economics

* Hold `L0` `srxd` idle RSS below `50 MiB` with zero upward dependencies (`cargo xtask arch check --strict`).
* Stay inside the `16 GiB` laptop envelope (`~11.5 GiB` baseline + `<= 1` `1.5 GiB` proof VM + `<= 2` `WorktreePreview` processes).
* Meet `< 2.0 s` p95 HMR hot-swap on the reference Blueprint, `< 50 ms` `O(1)` keyframe scrub, `< 3 s` Tier-A merge, and `< 1.8x` token overhead via shared frozen KV-prefix on multi-variant runs.

### Observability and SRE Debuggability

* Propagate `EXT_TAG_TRACE_CTX` (`TraceId` + `SpanId`) across `srx-design`, `srx-webview` IPC, `srx-proxy` loopback headers, `srxd/src/repro.rs`, `srxd/src/xr.rs`, `srx-dream`, and `ext_jcs` audit entries.
* Emit explicit `execution_mode` (`Live | Stubbed | Unavailable`) metrics from every provider and worker. Fail closed in `srx doctor` whenever a demo or promotion path reports `execution_mode != Live`.
* Export per-lane queue wait histograms (`srx_rpc_lane_wait_ms{lane}`), `srx_twin_active_count`, `srx_twin_rss_mib`, and proxy `403` origin-denial counters into `LocalTelemetryStore` and `DiagTopReport`.

### Layer 0 Plain-English UX, Rollout, and Rollback

* Hide internal terms (`HAVO`, `RFC-C1/C2`, `0x0008`, `DelegatedPolicyEnvelopeV1`, `CoW twin`, `TrustRank 0`, `PNXR`, `G10`, `inv-4`, `inv-8`, `Mandrh`) from default UI and CLI copy. Expose them only inside an expandable `Technical details` drawer.
* Maintain `N-1` handshake compatibility: older peers safely ignore unknown UTF-8 tokens inside `EXT_TAG_CAP_EXT_V2`.
* Freeze `srx-audit.db` at `user_version = 1`; store new audit metadata in `ext_jcs` keys (`"srx_preview_swap_v1"`, `"srx_variant_merge_v1"`, `"srx_timeline_fork_v1"`, `"srx_voice_stage_v1"`, `"srx_launch_wizard_v1"`).
* Gate new `srx-kernel.db` tables behind forward-only `KERNEL_V29+` `STRICT` DDL registered in `KERNEL_TABLE_PARTITIONS` (`Rewindable` vs. `NonRewindable`).

---

## Alternatives Considered

### Alternative A: Fold One Monolithic Normative Moments RFC into `design/havo.md`

* **Pros:** Keeps all Vyuha and experiential capabilities inside one file.
* **Cons:** `design/havo.md` already spans 369 lines as the non-normative HAVO gate authority. Mixing experiential wire and DDL details into it breaks single-authority ownership and slows future edits.
* **Reason for Rejection:** Rejected during review: keep `design/moments.md` as a non-normative crosswalk and route normative changes into narrow delta sub-RFCs after `design/grounding.md` lands `KERNEL_V28_DDL`.

### Alternative B: Host `LoopbackPreviewProxy` Inside `L0` `srxd`

* **Pros:** Avoids one local process hop between `srxd` and preview route lookup.
* **Cons:** Breaks the `srxd` zero-HTTP-server linkage wall ([srxd/Cargo.toml](../crates/srxd/Cargo.toml)) and threatens the `< 50 MiB` idle RSS budget.
* **Reason for Rejection:** Rejected during review: host the inbound `.localhost` HTTP and WebSocket proxy inside out-of-process `srx-proxy`, keeping `srxd` as route-lease broker only.

### Alternative C: Inject the `0x0008` Unverified Badge into Guest HTML DOM

* **Pros:** Displays the badge inside any browser or webview without host frame changes.
* **Cons:** Untrusted guest code can hide or spoof DOM nodes. Injection breaks strict guest CSP headers, hydration, and DOM snapshots.
* **Reason for Rejection:** Rejected during review: render `EXT_TAG_ASSURANCE_CARD` (`0x0008`) strictly inside Zone 0 native host chrome (`srx-ui` and `srx-kit`).

### Alternative D: Add a Client-Side JS Timeline Scrubber to Default `srx-web` Routes

* **Pros:** Enables continuous drag scrubbing inside browser tabs without opening `srx-ui`.
* **Cons:** Breaks `DOCUMENT_CSP` (`script-src 'none'`, `0 B JS`) across default `srx-web` routes and expands the browser attack surface.
* **Reason for Rejection:** Rejected during review: keep continuous 60fps scrubbing in native GPUI `srx-ui` and render discrete SSR GET step links plus `img-src 'self'` CAS PNGs in `srx-web`.

### Alternative E: Build Custom AST Auto-Splicing for `"A + flow from C"` Merges

* **Pros:** Attempts automated fine-grained structural combination across divergent UI and flow branches.
* **Cons:** Introduces brittle multi-language AST maintenance debt and bypasses `symbol_edit_leases` (`GraphCompleteness::Exact`) and `ReviewUnit` wave grouping.
* **Reason for Rejection:** Rejected during review: use Tier-A reverse-SCIP symbol-disjoint cherry-picks (`< 3 s`) and Tier-B bounded `srx-agent` conflict synthesis over `LocalRefineryQueue` emitting one `ReviewUnit`.

### Alternative F: Allow Live Overnight Production Canaries in Track A (or Ban Enterprise Canaries Permanently)

* **Pros:** Live overnight canaries collect real traffic signals without morning wait. A permanent global ban removes all canary risk across every deployment tier.
* **Cons:** Ungenerated code cannot carry a pre-signed action digest, and SLO rollbacks cannot undo `EffectClass::NonReversible` data corruption in Track A. A permanent global ban removes opt-in progressive rollouts on managed enterprise clusters.
* **Reason for Rejection:** Rejected by author: keep Track A strictly on hermetic shadow-twin runs (`0%` live traffic overnight) with biometric `ApprovalReceipt` promotion, and reserve opt-in `<= 5%` canary execution for enterprise and cluster deployments.

### Alternative G: Eject Moment 7 from Launch, or Open with Un-Narrowed Live Moment 7

* **Pros:** Ejecting Moment 7 keeps the launch laser-focused on the existing `srx demo --live` containment wedge. Un-narrowed live Moment 7 offers a broad business-creation pitch.
* **Cons:** Ejecting Moment 7 drops the Blueprint launch narrative. Un-narrowed live Moment 7 collides with Sharbh's CISO and Staff-Engineer ICP in [gtm.md](./gtm.md) and depends on fragile live DNS, ACME, and Stripe calls on stage Wi-Fi.
* **Reason for Rejection:** Rejected by author: pair narrowed offline-first Blueprint Moment 7 (`SANDBOX CUTOVER`) with the zero-leak containment check (`srx demo --live`) inside `srx launch`.

### Alternative H: Build Five-Slot Local Laptop Delta Multiplexing in Phase 1, or Cap Moment 2 Permanently at Two-Way

* **Pros:** Local multiplexing previews five variants on `16 GiB` laptops. A permanent two-way cap simplifies every hardware tier.
* **Cons:** Shared-runtime delta multiplexing adds cross-variant state-leak risk inside tight `16 GiB` RAM budgets. A permanent two-way cap wastes capacity on `>= 32 GiB` Linux `Mandrh` hosts.
* **Reason for Rejection:** Rejected by author: ship honest two-way `WorktreePreview` A/B on `16 GiB` laptops (`0` RAM stopped, `< 2 s` restart) plus Tier-A/B merge, and reserve five live VM twins for `>= 32 GiB` Linux `Mandrh`.

---

## Detailed Implementation Plan

This plan covers two tracks: (1) immediate publication of this non-normative map (`design/moments.md`), and (2) enumerated target files for Phases 0–3 executed via narrow delta sub-RFCs after [grounding.md](./grounding.md) lands `KERNEL_V28_DDL`. No implementation code appears in this document.

### Staged Sub-RFC Delivery Order

| Phase | Sub-RFC / Milestone | Scope | Prerequisite |
| :--- | :--- | :--- | :--- |
| **Doc Land** | `design/moments.md` | Publish non-normative map, register in `design/README.md`, cross-link in `design/havo.md`. | User approval of Step 5 |
| **Phase 0** | `RFC-M3`, `RFC-M5`, `RFC-M7`, Demo Spine | Inbound `srx-proxy` listener, real `srx-verify` repro wiring, `TimelineKeyframe` CAS capture, `MorningBriefing` read projection, offline `DSSE` `Blueprint` + `LaunchWizard`, `srx launch`. | `KERNEL_V28_DDL` landed |
| **Phase 1** | `RFC-M1`, `RFC-M2` (laptop), `RFC-M4` | `srx-design` write-back via `HashAnchoredEdit`, Zone 0 `0x0008` badge, two-way `WorktreePreview` A/B + Invisible-Delta Card + Tier-A/B merge, lazy-worker `srx why`. | Phase 0 green |
| **Phase 2** | `RFC-M6`, `RFC-M9A` | `ort` pin + opt-in OS loopback audio + zeroized PCM ring + `StageDraftOnly` private tray; `0x0A33` scrubbed snapshot push into `srxd/src/xr.rs`. | `OQ-M3` (`ort` clearance) |
| **Phase 3** | `RFC-M2B`, `RFC-M8`, `RFC-M9B` | Five live VM twins + Firecracker snapshot hibernate/wake on `>= 32 GiB` `Mandrh`; `sharbh-enterprise` `WASI 0.3` SDK; external `Prangri` `OpenXR` peer. | `Shulni G10`, `Prangri Gfx-M2` |

### Target Files to Create or Modify

#### Documentation (Immediate Publication)

1. **`design/moments.md` (Create)**
   * **Type / Scope:** Non-normative technical design map (`0` DDL, `0` `CapFlags`, `0` opcodes, `0` crates).
   * **Proposed Changes:** Copy finalized contents of `design_draft.md` into `design/moments.md` following ASD-STE100 Issue 9 header rules.
2. **`design/README.md` (Modify)**
   * **Type / Scope:** Design directory index.
   * **Proposed Changes:** Register `./moments.md` in the Technical Design Documents table with a one-line non-normative summary.
3. **`design/havo.md` (Modify)**
   * **Type / Scope:** HAVO umbrella map.
   * **Proposed Changes:** Add one reference link to `./moments.md` in the header `References` line without altering gate tables.
4. **`journeys/README.md` (Modify — Phase 0)**
   * **Type / Scope:** Executable developer journey registry.
   * **Proposed Changes:** Register the three-act offline `srx launch` demo journey with zero `--demo-mode` bypasses in `L0`–`L2`.

#### Phase 0–3 Delta Sub-RFC Targets (`Tantrh/sharbh`)

5. **`crates/srx-proto/src/version.rs`, `twin.rs`, `xr.rs` (Modify — Phases 0–2)**
   * **Type / Scope:** Wire contracts (`#![no_std]` + `alloc`).
   * **Proposed Changes:** Add `EXT_TAG_CAP_EXT_V2` UTF-8 tokens (`preview_hotswap_v1`, `variant_matrix_v1`, `timeline_scrub_v1`, `causal_why_v1`, `briefing_canary_v1`, `voice_meeting_v1`, `blueprint_launch_v1`), disjoint opcodes (`0x0210..=0x0212`, `0x0413..=0x0415`, `0x0934`, `0x0A21..=0x0A23`, `0x0A33`, `0x0BEA..=0x0BEB`, `0x0C01..=0x0C04`, `0x0C20..=0x0C23`, `0x0D9D..=0x0D9E`), `WorktreePreview` label distinct from `Tier1MicroVm`, and `Hibernated` state only for `Mandrh`. Spend `0` primary `CapFlags` bits.
6. **`crates/srx-sandbox/src/preview.rs`, `proxy_server.rs`, `twin.rs` (Modify — Phases 0–1)**
   * **Type / Scope:** Out-of-process proxy and twin facade.
   * **Proposed Changes:** Bind the live inbound `.localhost` HTTP/WS reverse proxy and atomic `branch_slug -> leased_port` swapper inside `srx-proxy` (`--features proxy`), propagate `EXT_TAG_TRACE_CTX` loopback headers, export proxy `403` counters, and wire `Tier1RuntimeTwinProvider` to real `Mandrh` UDS RPC with truthful `execution_mode`.
7. **`crates/srx-store/src/ddl.rs`, `partitions.rs` (Modify — Phases 0–1)**
   * **Type / Scope:** Forward-only `KERNEL_V29+` `STRICT` DDL and partition registry.
   * **Proposed Changes:** Add `variant_groups`, `variant_members`, `timeline_keyframes`, and `blueprint_scaffolds` as `TableRewindClass::Rewindable`, plus `canary_rollout_epochs` and `launch_wizard_receipts` as `TableRewindClass::NonRewindable`. Keep `srx-audit.db` frozen at `user_version = 1` using versioned `ext_jcs` keys.
8. **`crates/srxd/src/rpc_lanes.rs`, `repro.rs`, `twin.rs`, `xr.rs`, `havo.rs`, `envelopes.rs` (Modify — Phases 0–2)**
   * **Type / Scope:** `L0` daemon control plane (`< 50 MiB` RSS, zero upward deps).
   * **Proposed Changes:** Route new opcodes to `Sandbox`, `Review`, or `Serial` lanes; export `srx_rpc_lane_wait_ms{lane}`, `srx_twin_active_count`, and `srx_twin_rss_mib`; dispatch `repro` requests to lazy `srx-verify` workers; add `0x0A33` `SocketPlane::Worker` snapshot push plus TTL and per-peer rate limits to `xr.rs`; keep `srxd` free of upward crate edges.
9. **`crates/srx-verify/src/replay_tape.rs`, `repro.rs` (Modify — Phase 0)**
   * **Type / Scope:** Deterministic replay and verification worker.
   * **Proposed Changes:** Enforce `ReplayHarnessContract` (virtual clocks, PII/secret scrub, hermetic egress cassette stubber, `2 GiB` ring cap, `FidelityBadge::stubbed_boundaries`) and emit `<= 64` `TimelineKeyframe` CAS records per run.
10. **`crates/srx-design/src/scrub.rs`, `session.rs` (Modify — Phase 1)**
    * **Type / Scope:** Visual edit worker.
    * **Proposed Changes:** Convert sanitized `CssTokenDiff` edits on instrumented Blueprints into `HashAnchoredEdit` requests routed through `srx-agent/src/edit.rs` and trigger `VerifyLane 0` before `srx-proxy` swaps routes.
11. **`crates/srx-agent/src/runtime.rs`, `edit.rs` (Modify — Phases 0–1)**
    * **Type / Scope:** Planning and conflict-synthesis worker.
    * **Proposed Changes:** Wire `execute_hyperplan_worker` to `dispatch_intent` (replacing the static 1-task stub) and implement Tier-B bounded synthesis (`15–45 s`) emitting one unified `ReviewUnit` over `LocalRefineryQueue`.
12. **`crates/srx-index/src/lib.rs`, `crates/srx-telemetry/src/twin.rs` (Modify — Phases 1–2)**
    * **Type / Scope:** Lazy search and observability workers.
    * **Proposed Changes:** Extract normalized `code.*` semconv coordinates and commit SHAs in `ingest_otlp_error_skeleton`; expose deterministic Tier-A reverse-SCIP disjoint check; implement `CausalCorrelator` join with `Exogenous / Unreproducible Locally` bucket; push scrubbed `XrSceneDeltaV1` snapshots (`<= 256` nodes, `<= 512` edges, `<= 64 KiB`) over `0x0A33`.
13. **`crates/srx-ui/src/subsystems.rs`, `ide.rs` (Modify — Phases 0–1)**
    * **Type / Scope:** Native GPUI desktop surface.
    * **Proposed Changes:** Render Zone 0 `0x0008` provenance chrome outside guest DOM, continuous 60fps `TimelineKeyframe` scrubber, two-way `WorktreePreview` split tabs, four-pill Invisible-Delta Card, fault-injection lenses, Isolation Guarantee Banner, and `Technical details` drawer.
14. **`crates/srx-web/src/repro.rs`, `twin.rs`, `envelopes.rs` (Modify — Phases 0–1)**
    * **Type / Scope:** `0 B JS` SSR web shell (`DOCUMENT_CSP`).
    * **Proposed Changes:** Add discrete `<form method="GET">` step links and `img-src 'self'` CAS PNG frames for scrubber, variant comparison, `MorningBriefing` ratification, and `LaunchWizard` dry-run/signed-apply POSTs (`form-action 'self'`).
15. **`crates/srx-voice/src/speech.rs`, `crates/srx-onnx/src/lib.rs` (Modify — Phase 2)**
    * **Type / Scope:** Offline speech worker.
    * **Proposed Changes:** Replace `stub_transcript` with `ort`-backed Parakeet STT behind explicit OS loopback audio capture, bounded `<= 30 s` zeroized PCM rings, `AudioCallRoom` peer attribution, `VoiceError::SpeakerIdBanned`, and `StageDraftOnly` output into `roam`/`inbox_events`.
16. **`crates/srx-wasm/Cargo.toml`, `src/lib.rs` (Modify — Phase 3)**
    * **Type / Scope:** `L4` extension host.
    * **Proposed Changes:** Enable `wasmtime` `component-model` feature strictly behind `aot-wasmtime` for single-workspace `Cedar`-gated `srx:personalize@0.1.0` WIT guests.
17. **`crates/srx/src/main.rs` (Modify — Phases 0–1)**
    * **Type / Scope:** CLI entrypoints (`K-INV-15` zero extra crate deps).
    * **Proposed Changes:** Add `srx launch` (disjoint from `srx demo`), `srx why`, `srx verify receipt` stage invocation, and fail-closed `srx doctor` readiness checks blocking `execution_mode != Live`.

#### Sibling Repository Boundary Contracts

18. **`Tantrh/mandrh` (`mn-vmm`, `mn-cli`) (Phase 3)**
    * **Type / Scope:** Linux microVM host primitive.
    * **Proposed Changes:** Implement snapshot-to-NVMe hibernate/wake (`0x0D9D..=0x0D9E`) verifying `VMGenID` and `PRNG` reseed on 100% of wakes (`DEF-MN-02`) and cap `<= 5` live VM twins on `32 GiB` hosts.
19. **`Tantrh/prangri` (`pn-seam`, `pn-xr`) (Phase 3)**
    * **Type / Scope:** External XR peer (single `PNXR` v1 wire authority).
    * **Proposed Changes:** Sync `./prangri` submodule to `00527b2b` (`ADR-0021`), lock `PNXR` v1 cross-repo golden hex vectors, and build the external `OpenXR` peer post-`Gfx-M2`.
20. **`Tantrh/shulni` (`srx-sn`) & `Tantrh/sharbh-enterprise` (Phase 3)**
    * **Type / Scope:** Post-`G10` `WASI 0.3` emitter and one-way commercial consumer.
    * **Proposed Changes:** Emit tenant-agnostic signed `.wasm` artifacts from `shulni`; host multi-tenant registries, KMS, metering, and opt-in `<= 5%` canary rollout controllers inside `sharbh-enterprise` only (`ADR-0020`).

### Verification Plan

* **Doc Publication Gate (Immediate):** `cargo xtask docs sync && cargo xtask docs check` exits `0` with ASD-STE100 Issue 9 headers, synced counts, and valid relative links.
* **Architectural Walls (Every Phase):** `cargo xtask arch check --strict` (`0` upward deps in `srxd`, `0` sibling Cargo edges), `cargo xtask ratchet check` (`ADR-0054`), and `cargo xtask validate` (`ADR-0020` zero entitlement code in `sharbh`).
* **Phase 0 Gates:** `srxd` idle RSS `< 50 MiB`; `srx-web` `DOCUMENT_CSP` and `validate_bundle_hygiene` (`0 B JS`); `AirgapLocal` zero-network Blueprint scaffold and dry-run `LaunchWizard`; `srx doctor` reports `execution_mode == Live`; `10/10` consecutive headless `srx-drive` runs of `srx launch` finish in `<= 480 s` with `< 5 s` per-act `HolisticCheckpoint` recovery.
* **Phase 1 Gates:** `p95 < 2.0 s` HMR benchmark on the reference Blueprint; Zone 0 `0x0008` test proving zero guest DOM mutation; `16 GiB` ceiling test (`MAX_CONCURRENT_LAPTOP_TWINS = 1`, `<= 2` `WorktreePreview` slots); property tests for Tier-A disjoint merge and Tier-B conflict escalation to `ReviewUnit`; deterministic `trace_id -> symbol_id -> repro_id` golden test including `Exogenous` bucket.
* **Phase 2 Gates:** `AirgapLocal` audio egress-denial test; `VoiceError::SpeakerIdBanned` and `human_approved == false` invariant tests; 30-minute synthetic audio constant-RSS PCM test; `srxd/src/xr.rs` fuzz test (`<= 256` nodes, `<= 512` edges, `<= 64 KiB`, `PN-ASSURE-01..02` stripping, `0` upward deps in `cargo tree -p srxd`).
* **Phase 3 Gates:** `PNXR` v1 golden-vector parity plus `Gfx-M2` shader-guard gate; `Mandrh` `100%` `VMGenID` and `PRNG` reseed verification across wake cycles; `<= 5` live VM twins memory ceiling test on `32 GiB` Linux host.

---

## Research Evidence Base

| Paper | Relation | Domain | Application in This Map |
| :--- | :--- | :--- | :--- |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Micro-kernel isolation supports the `< 50 MiB` `srxd` idle RSS cap and lazy worker boundaries for all nine moments. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` deny-wins policy underpins `ApprovalReceipt` promotion gates and Zone 0 `0x0008` provenance rules. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` separates trusted control flow from `TrustRank 0` audio, Blueprint, and guest DOM inputs. |
| [`2403.19708v3`](https://arxiv.org/abs/2403.19708v3) | `adopt` | [decoding](../research/decoding.md) | `CachedAttention` informs shared frozen KV-prefix routing for five-VM `Mandrh` comparisons without laptop `mmap` sharing. |
| [`in-toto` (`W2967772953`)](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | Layout attestations ground `DSSE`-signed `Blueprint` bundles and prior-night `srx verify receipt` stage checks. |
| [`2612.06013v1`](https://arxiv.org/abs/2612.06013v1) | `adopt` | [verification](../research/verification.md) | Hardened checker testing grounds `VerifyLane 0`/`1`, `ReplayHarnessContract`, and `execution_mode == Live` gates. |

--------------------------------------------------------------------------------

*Drafted with EGM*



