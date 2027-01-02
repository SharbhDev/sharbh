# Sharbh Vyuha Self-Improving ADE and HAVO Umbrella Map

* **Author:** Sarvex ☠ Jatasra (@sarvex) <sarvex.jatasra@gmail.com>
* **Version:** `0.0.1`
* **Status:** Active (Non-Normative Multi-Horizon Umbrella Map)
* **Date:** `2026-12-31`
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [Experiential Moments](./moments.md) | [Vyuha Consolidation](./vyuha.md) | [Convergence](./convergence.md) | [RFC-H1 Attention](./attention.md) | [RFC-H1B Speculate](./speculate.md) | [RFC-H1C Checkers](./checkers.md) | [RFC-H2 Envelopes](./envelopes.md) | [RFC-H3 Evolution](./evolution.md) | [RFC-H4 Graph (Shulni)](https://github.com/Tantrh/shulni/blob/main/design/graph.md) | [Shulni ADR-0013](https://github.com/Tantrh/shulni/blob/main/adr/0013-graph.md) | [Prangri XR Peer RFC](https://github.com/Tantrh/prangri/blob/main/design/xr.md) | [Checkpoint 0C Bootstrap](./bootstrap.md) | [Review Units (RFC-A)](./review.md) | [Contracts (RFC-B)](./contracts.md) | [Reproducers (RFC-C1)](./repro.md) | [Runtime Twins (RFC-C2)](./twin.md) | [Frontier](./frontier.md) | [Reality-to-Proof](./reality.md) | [Multica Parity](./multica.md) | [Edge Ingress](./ingress.md) | [Enterprise](./enterprise.md) | [Business Model](./business.md) | [Roadmap](./roadmap.md) | [ADR-0007: Sandbox](../adr/0007-sandbox.md) | [ADR-0009: Shulni](../adr/0009-shulini.md) | [ADR-0020: Commercial](../adr/0020-commercial.md) | [ADR-0033: Mandrh](../adr/0033-mandrh.md) | [ADR-0034: Rings](../adr/0034-rings.md) | [ADR-0038: Frontier](../adr/0038-frontier.md) | [ADR-0040: Convergence](../adr/0040-convergence.md) | [ADR-0041: Schema](../adr/0041-schema.md) | [ADR-0042: Bootstrap](../adr/0042-bootstrap.md) | [ADR-0044: Multica](../adr/0044-multica.md) | [ADR-0045: Attention](../adr/0045-attention.md) | [ADR-0046: Ingress](../adr/0046-ingress.md) | [ADR-0047: Studios](../adr/0047-studios.md) | [ADR-0048: Twins](../adr/0048-twin.md) | [ADR-0049: Speculate](../adr/0049-speculate.md) | [ADR-0050: Checkers](../adr/0050-checkers.md) | [ADR-0052: Envelopes](../adr/0052-envelopes.md) | [ADR-0053: Evolution](../adr/0053-evolution.md) | [Core Principles](../principles/README.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary

| Term | Definition |
| :--- | :--- |
| `Checkers-First` | Policy that requires a deterministic check or proof receipt before Sharbh promotes generated code. |
| `DelegatedPolicyEnvelopeV1` | Future human-signed, tighten-only Cedar policy envelope with TTL, spend cap, and instant revocation. |
| `Deterministic Check` | Reproducible verification check such as a compiler, test suite, AST rule, `srx_eval_v1`, or SMT proof. |
| `HAVO` | Human Attention per Verified Outcome: active human review effort spent per deduplicated verified `task_id`. |
| `Lexicographic HAVO` | Ranked metric order where Rank 1 safety floors outrank Rank 2 attention effort and Rank 3 cost. |
| `N-1 Verifier` | Immutable, human-signed previous-generation verifier bundle stored outside dirty candidate worktrees. |
| `One-Way Door` | Day-1 wire, schema, or custody choice that is expensive or impossible to reverse after release. |
| `Probabilistic Heuristic` | Non-deterministic estimate such as a taste prior, value ranker, or LLM review note. |
| `Quarantine` | Zero-footprint isolation of an external `Interop` capability outside Track A `L0`–`L3` crates. |
| `Speculative Drafts` | Opt-in, AC-only, disposable pre-build artifacts stored separately from `shadow_outbox`. |
| `Track A` | Frozen `44`-crate pure-Rust `sharbh` workspace with zero sibling repository Cargo edges. |
| `Track B` | Separate sibling repositories (`shulni`, `prangri`, `mandrh`) excluded from Track A builds. |
| `Two-Way Door` | Reversible policy, heuristic, or UI choice that teams can adjust at read time without migration loss. |
| `Vyuha` | Multi-repository Sharbh ecosystem (`sharbh`, `shulni`, `prangri`, `mandrh`, and private `sharbh-enterprise`). |

---

## Overview

This document is the non-normative umbrella map for all `18` **Sharbh Vyuha** self-improving ADE and **HAVO** capabilities (`12` frontier capabilities and `6` bottleneck levers). It adopts the **Umbrella + Quarantine** architecture across `sharbh`, `shulni`, `prangri`, `mandrh`, and private one-way consumer `Tantrh/sharbh-enterprise` ([ADR-0020](../adr/0020-commercial.md)).

> **Non-Normative Rule:** This document defines zero `CREATE TABLE` DDL, allocates zero `CapFlags` bits, assigns zero `rpc_kind` opcodes, and proposes zero new Track A crates. Owning RFCs and ADRs hold all normative contracts.

### Live `origin/main` Baseline (`534fd3ec5`)

* **Workspace freeze:** `44` pure-Rust Track A crates across `L0`–`L4` with zero upward Cargo edges ([ADR-0034](../adr/0034-rings.md), [ADR-0040](../adr/0040-convergence.md)).
* **Daemon budget:** `L0` `srxd` targets `< 50 MiB` idle RSS and `< 150 ms` cold start on `16 GiB` laptops.
* **Audit store:** `srx-audit.db` remains frozen at `user_version = 1` with append-only hash chains and `< 4 KiB` RFC 8785 JCS pointers.
* **Kernel schema ladder:** `KERNEL_SCHEMA_VERSION = 27` (`105` `STRICT` tables, [ADR-0053](../adr/0053-evolution.md)).
* **Wire budget:** `CapFlags` uses `52/64` bits (`1 << 0..=1 << 51`). All new Vyuha capabilities spend `0` primary `CapFlags` bits and negotiate via UTF-8 tokens in `EXT_TAG_CAP_EXT_V2 = 0x0009`.
* **Opcode budget:** `HAVO_RANGE` occupies `0x0DF0..=0x0DF5`. `CHECKER_RANGE` occupies `0x0DF6..=0x0DF8` ([ADR-0050](../adr/0050-checkers.md)). `ENVELOPE_RANGE` occupies `0x0DF9..=0x0DFF` ([ADR-0052](../adr/0052-envelopes.md)). `DREAM` block `0x0BE0..=0x0BFF` hosts `0x0BE0..=0x0BE3` ([ADR-0049](../adr/0049-speculate.md)) and `0x0BE4..=0x0BE9` ([ADR-0053](../adr/0053-evolution.md)).
* **Landed Track A milestones:** `ADR-0038` (`Accepted`), `RFC-A` (`design/review.md`, `review_proof.rs`, `Lane::Control`/`Lane::Serial` routing for `0x0DDB`/`0x0DDA`), `RFC-B` (`design/contracts.md`, `KERNEL_V17_DDL`, `0x0DE5..=0x0DEA`), `RFC-C1` (`design/repro.md`, `KERNEL_V19_DDL`, `0x0DBC..=0x0DBF`), `RFC-C2` (`design/twin.md`, `ADR-0048`, `EXT_CAP_TWIN_V1`, `0x0D99..=0x0D9C`), `ADR-0044` (`design/multica.md`, `KERNEL_V20_DDL`), `RFC-H1` (`design/attention.md`, `ADR-0045`, `KERNEL_V21_DDL`, taste hardening `50f2a5765`), Checkpoint `0C` + `0C-B` (`design/bootstrap.md`, `ADR-0042`), `ADR-0046` (`design/ingress.md`, `KERNEL_V22_DDL`, `0x0148..=0x014F`), `ADR-0047` (`studios`), `RFC-H1B` (`design/speculate.md`, `ADR-0049`, `KERNEL_V24_DDL`, `0x0BE0..=0x0BE3`), `RFC-H1C` (`design/checkers.md`, `ADR-0050`, `KERNEL_V25_DDL`, `0x0DF6..=0x0DF8`), `RFC-H2` (`design/envelopes.md`, `ADR-0052`, `KERNEL_V26_DDL`, `0x0DF9..=0x0DFF`), and `RFC-H3` (`design/evolution.md`, `ADR-0053`, `KERNEL_V27_DDL`, `0x0BE4..=0x0BE9`).
* **Open pre-Horizon-2 baseline seams:** `crates/srx-verify/src/replay_tape.rs` is now the single canonical `ReplayTapeV2` ([ADR-0050](../adr/0050-checkers.md)). `Mandrh` host epoch-bound `DEF-MN-02` barriers and clone divergence landed (`ec71e4f`); live Linux KVM multi-libc guest snapshot tests remain deferred in `Mandrh`. Checkpoint `0C-B`, `RFC-H1B`, and `RFC-H1C` are landed.

---

## The Problem

Teams lose hours to noisy agent prompts, manual diff review, flaky checks, and merge collisions. A single monolithic RFC for all `18` self-improving ADE capabilities creates severe risks: it collides with accepted ADRs ([ADR-0007](../adr/0007-sandbox.md), [ADR-0009](../adr/0009-shulini.md), [ADR-0038](../adr/0038-frontier.md), [ADR-0040](../adr/0040-convergence.md)), exhausts tight `CapFlags` and `rpc_kind` budgets, overloads `16 GiB` laptops, and blurs human approval boundaries (`P-03`).

The **Umbrella + Quarantine** approach routes every capability to one owning repository and horizon. It locks Day-1 one-way doors now and blocks research-horizon scope from delays to Track A `v0.1.0` and `v0.2.0`.

---

## Goals

* Map all `18` capabilities (`12` frontier items and `6` bottleneck levers) to one owning repository, RFC track, and live status.
* Bind optimization choices to **Lexicographic `HAVO`**, with hard safety floors above attention time and cost.
* Keep Track A frozen at `44` crates, `srxd < 50 MiB` idle RSS, `srx-audit.db` v1, and offline solo sovereignty (`P-08`).
* Record Day-1 one-way doors, quantitative exit gates, stop-loss triggers, and 3 AM SRE observability contracts in one index.
* Keep public `Tantrh` repositories free of commercial entitlement code and billing meters ([ADR-0020](../adr/0020-commercial.md)).

## Non-Goals

* Defining new SQLite tables, wire opcodes, `CapFlags` bits, or Cargo crates inside this document.
* Adding empty `Enforced By` rows to [DEFERRED.md](../DEFERRED.md). That file is the CI-guarded executable-enforcement register (`DEF-001..DEF-006`). Quarantined external `Interop` capabilities stay tracked in this umbrella map instead.
* Enabling `WASI 0.3` Component Model inside Day-1 Track A before `Shulni` passes gate `G10`.
* Sharing disk or `mmap` KV caches across parallel CoW worktrees on `16 GiB` laptops.
* Autonomous `NonReversible`, `ForcePush`, `DeclassificationReceipt`, or unilateral external commitments without a `GOVERNANCE.md` `P-03` amendment.
* Embedding a 3D canvas, wallet stack, or zero-knowledge prover inside Sharbh `L0`–`L3` crates.

## Open Questions

* **`OQ-H1` (Resolved):** Checkpoint `0C-B` landed (`ee5f74b5d`, [bootstrap.md](./bootstrap.md)).
* **`OQ-H2` (Resolved):** `RFC-H1B` landed (`8c56b3732`, [ADR-0049](../adr/0049-speculate.md)); `speculate_allow_headless_mains` governs headless Linux mains hosts.
* **`OQ-H3` (Resolved — `RFC-H2` revocation SLA):** Signed `EmergencyFreezeFrameV1` (`selector_scope = "delegated"`) propagates over the VPC `iroh` QUIC mesh (`srx-relay` / self-hosted mTLS relay) on `Lane::Control` with a `<= 5 s` fail-closed heartbeat lease ([envelopes.md](./envelopes.md), [ADR-0052](../adr/0052-envelopes.md)).
* **`OQ-H4` (Resolved — `RFC-H3` GPU baseline):** Blind held-out `srx-oracle` `eval_runs` plus `ADEMark` task suites gate promotion (`>= +500` bp `pass^3`, `<=` USD per verified outcome, `64` synthetic canaries with `0` leaks, and signed `DeclassificationReceipt`; [evolution.md](./evolution.md), [ADR-0053](../adr/0053-evolution.md)).

---

## Lexicographic HAVO and Two-Vocabulary Ergonomics

Scalar `HAVO` rewards unsafe click-through speed. Sharbh uses **Lexicographic `HAVO`** with three strict ranks:

1. **Rank 1 (Hard Safety Floors):** Zero `P-03` consent bypasses. Zero heuristic overrides of deterministic checks. Zero P0 or P1 silent escapes across `30` days (`>= 500` items).
2. **Rank 2 (Human Attention):** Median `human_active_review_ms` and `human_prompt_interrupts` per deduplicated verified `task_id`.
3. **Rank 3 (Resource Cost):** Total USD and token spend per deduplicated verified outcome.

### Plain-English UX Rules

* **Reversibility-first prompt gate:** Apply reversible choices silently with one-line provenance and an `UndoToast` or `Restore Point`. Prompt upfront only for uncertain, hard-to-reverse decisions (`<= 5` bullets) plus mandatory `P-03` approvals.
* **Six UI primitives:** Default `CLI`, `TUI`, `Desktop`, and `Web` screens use six terms: `Restore Point`, `Task`, `Session`, `Permission Scope`, `Proof Receipt`, and `Review Bundle`.
* **Safe recovery switch:** `srx --safe-mode` disables taste defaults, speculative drafts, and learned heuristics in one command.
* **Check vs. heuristic split:** Display **`Deterministic Check`** for compilers, tests, AST rules, `srx_eval_v1`, and SMT proofs. Display **`Probabilistic Heuristic`** for taste priors, value rankers, and LLM notes. Never overload `Bucket N` across billing and checks.
* **Visible taste provenance:** Each taste-derived default shows one provenance line with `[Pin as repo rule]` and `[Forget]`. Users inspect and clear priors via `srx taste show` and `srx taste reset`. Day-1 taste priors use deterministic counts with zero `srx-onnx` model on the prompt path.
* **Visible partial index:** When `srx-index` drops from `Exact` to `Partial`, display a `Partial code index` badge and serialize conflicting edits.

---

## Multi-Horizon Capability Map (All 18 Capabilities)

```mermaid
flowchart LR
    subgraph TrackA["Track A: sharbh (44 Crates, L0-L4)"]
        BASE["Landed: RFC-A, B, C1, C2, H1, H1B, H1C, H2, 0C-B"]
        CB["0C-B Landed: Hub + Outbox + Quorum"]
        H1B["RFC-H1B Landed: Speculative Drafts"]
        H1C["RFC-H1C Landed: Lane 1 Wasm + OCC"]
        H2["RFC-H2 Landed: envelopes.md"]
        BASE --> CB
        BASE --> H1B
        BASE --> H1C
        H1B --> H2
        H1C --> H2
    end
    subgraph TrackB["Track B: Sibling Repos (Zero Reverse Cargo Edges)"]
        SH["shulni: RFC-H4 Landed graph.md (ADR-0013, Post-G10 Gate)"]
        MN["mandrh: mn-attest + DEF-MN-02"]
        PR["prangri: Peer XR Client (Interop)"]
    end
    subgraph OffBox["Off-Box and Private Consumer"]
        H3["RFC-H3 Landed: evolution.md (ADR-0053)"]
        ENT["sharbh-enterprise (One-Way Consumer)"]
        Q["External Interop Quarantine: Markets / ZK"]
    end
    H2 --> H3
    H2 --> SH
    MN -. "IPC / Attestation" .-> H2
    MN -. "TEE Host" .-> Q
    PR -. "xr_peer_v1 IPC" .-> TrackA
    TrackA -. "One-Way Dep" .-> ENT
```

| # | Capability | Owning Repo | RFC Track | Live Status | Owning Doc / ADR | Net-New Seam or Quarantine Boundary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Human bandwidth: taste capture, assumption lists, reversibility prompts | `sharbh` | `RFC-A` + `RFC-H1` | `Landed` | [review.md](./review.md), [attention.md](./attention.md), [ADR-0045](../adr/0045-attention.md) | `taste_priors`, `taste_event_dedup`, `havo_attention_rollups`, `0x0DF0..=0x0DF5`. |
| 2 | Verification: `Checkers-First` and reusable checker library | `sharbh` | `RFC-H1` + `RFC-H1C` | `Landed` (`Lane 0` + `Lane 1`) | [attention.md](./attention.md), [checkers.md](./checkers.md), [ADR-0050](../adr/0050-checkers.md) | `Lane 0` live; `checker_library_stats` (`KERNEL_V25_DDL`) landed in `RFC-H1C`. |
| 3 | Consistency: semantic index and symbol-level OCC transactions | `sharbh` | `ADR-0040` + `RFC-H1C` | `Landed` | [convergence.md](./convergence.md), [checkers.md](./checkers.md), [ADR-0050](../adr/0050-checkers.md) | Contention-gated `symbol_edit_leases` (`Exact` graph only, max `2` retries). |
| 4 | Memory and context: scrubbed trajectory logs and prefix leases | `sharbh` | `ADR-0038` + `RFC-H1C` | `Landed` | [frontier.md](./frontier.md), [checkers.md](./checkers.md), [ADR-0050](../adr/0050-checkers.md) | Canonical `replay_tape.rs` merge landed in `RFC-H1C`; zero laptop KV share. |
| 5 | Latency: idle, AC-only local speculative pre-builds | `sharbh` | `RFC-H1B` | `Landed` | [speculate.md](./speculate.md), [ADR-0049](../adr/0049-speculate.md) | `speculative_prebuilds` (`KERNEL_V24_DDL`), `srx-sys::hardware` `PowerSourceProbe`, `SpeculatePlanItem`. |
| 6 | Trust: capability-sealed generated code components | `sharbh` -> `shulni` | `ADR-0040` -> `RFC-H4` | `Folded` (MVP) / `Landed` (Track B `WASI 0.3`; Track A post-`G10`) | [ADR-0007](../adr/0007-sandbox.md), [RFC-H4 Graph](https://github.com/Tantrh/shulni/blob/main/design/graph.md), [Shulni ADR-0013](https://github.com/Tantrh/shulni/blob/main/adr/0013-graph.md) | Linear-memory `srx_eval_v1` now; Track A `WASI 0.3` waits for `Shulni` gate `G10`. |
| 7 | Empirical future-cost badges (fan-out, churn, RSS deltas) | `sharbh` | `RFC-A` + `RFC-H1` | `Landed` | [attention.md](./attention.md), [ADR-0045](../adr/0045-attention.md) | Unweighted `ReviewProofGetV2Resp` badges on `0x0DD9`; no composite gate score. |
| 8 | ADE builds itself (self-host gated by own evals) | `sharbh` | `Checkpoint 0C` + `0C-B` | `Landed` (`0C` + `0C-B`) | [bootstrap.md](./bootstrap.md), [ADR-0042](../adr/0042-bootstrap.md) | External `N-1` verifier, `hub` merge, `"srx_bootstrap_v1"` outbox, `quorum_m >= 2`, and `< 5 s` `FREEZE` live. |
| 9 | Kill the file and repo (content-addressed semantic graph) | `shulni` | `RFC-H4` (Track B) | `Landed` (Track B `ADR-0013`; Track A post-`G10`) | [RFC-H4 Graph](https://github.com/Tantrh/shulni/blob/main/design/graph.md), [Shulni ADR-0013](https://github.com/Tantrh/shulni/blob/main/adr/0013-graph.md), [ADR-0009](../adr/0009-shulini.md) | Out-of-process `Interop` (`CLI`/`LSP`/`.wasm`) with `.sn`/Git export views. |
| 10 | Humans review intent, not diffs, plus proof-carrying code | `sharbh` + `shulni` | `RFC-A` -> `RFC-H4` | `Landed` (`RFC-A` + Track B `ADR-0013`; Track A post-`G10`) | [review.md](./review.md), [RFC-H4 Graph](https://github.com/Tantrh/shulni/blob/main/design/graph.md), [Shulni ADR-0013](https://github.com/Tantrh/shulni/blob/main/adr/0013-graph.md) | `review_proof.rs` and `Lane::Control` live; Track A `.sn` proofs wait for `G10`. |
| 11 | Nightly per-repo LoRA adapters and off-box context forks | `sharbh` + `mandrh` + `sharbh-enterprise` | `RFC-H3` | `Landed` (`v0.4.0+`) | [evolution.md](./evolution.md), [ADR-0053](../adr/0053-evolution.md) | Off-box `>= 64 GiB` GPU, `LoraJobAdapter`, blind `eval_runs`, `DeclassificationReceipt`. |
| 12 | Code world model, partial-change scorer, and guided search | `sharbh` + `mandrh` + `sharbh-enterprise` | `RFC-H3` | `Landed` (`v0.4.0+`) | [evolution.md](./evolution.md), [ADR-0053](../adr/0053-evolution.md) | `ChangeValueRanker` probabilistic rank only; `SearchUsdCap <= 2x` single-shot. |
| 13 | Evolving agent populations (prompts, tools, heuristics) | `sharbh` + `mandrh` | `RFC-H3` | `Landed` (`v0.4.0+`) | [evolution.md](./evolution.md), [ADR-0053](../adr/0053-evolution.md) | `PolicyNonWideningVerifier` (`cedar_smt`/`cvc5`); `Zone 0`/`Zone 1` locked. |
| 14 | Dev/prod closed loop behind proof and policy gates | `sharbh` + `mandrh` + `sharbh-enterprise` | `RFC-C1`/`C2` + `RFC-H2` | `Landed` (`C1`/`C2` + `H2`) | [repro.md](./repro.md), [twin.md](./twin.md), [envelopes.md](./envelopes.md), [ADR-0052](../adr/0052-envelopes.md) | `DelegatedPolicyEnvelopeV1` with `< 5 s` `Lane::Control` revoke; `P-03` ceiling. |
| 15 | Company as a compiler (product/QA/security/growth loop) | `sharbh` + `sharbh-enterprise` | `RFC-H2` | `Landed` (`H2`) | [envelopes.md](./envelopes.md), [business.md](./business.md), [ADR-0052](../adr/0052-envelopes.md) | Hypothesis, draft experiment, proof receipt, and human ratification loop only. |
| 16 | Cross-company A2A contract negotiation and upstream fixes | `sharbh` + `sharbh-enterprise` | `RFC-B` + `RFC-H2` | `Landed` (`B` + `H2`) | [contracts.md](./contracts.md), [envelopes.md](./envelopes.md), [ADR-0052](../adr/0052-envelopes.md) | `TrustRank 0` counteroffer and human ratification state machine (`CallA2a`). |
| 17 | Trustless compute markets, ZK proofs, and on-chain escrow | `mandrh` + external `Interop` | Quarantine | `Quarantined` | [mandrh.md](./mandrh.md), [ADR-0033](../adr/0033-mandrh.md) | Core keeps `mn-attest` TEE/UKI only; markets/ZK run behind `srx-proxy`. |
| 18 | Ambient spatial XR and voice development | `prangri` + `srx-voice` | Quarantine | `Quarantined` (`Prangri` `pn-seam` `18cfb7fb` + `ADR-0021`; `Sharbh` `EXT_CAP_XR_PEER_V1`/`srx-voice`/`srxd` `d32926c36`, `d155f7eb8`; peer post-`Gfx-M2`) | [gui.md](./gui.md), [ADR-0034](../adr/0034-rings.md), [Prangri XR Peer RFC](https://github.com/Tantrh/prangri/blob/main/design/xr.md), [Prangri ADR-0021](https://github.com/Tantrh/prangri/blob/main/adr/0021-xr.md) | External peer (`"xr_peer_v1"`); honors `P-06` §4 and biometric step-up rules. |

*Note on `Tantrh/sharbh-enterprise`:* Private one-way consumer owns managed fleet LoRA, HA `StateSyncAdapter` Postgres, org-wide `OrgMdm` envelope distribution, and commercial custody. Public repositories carry zero entitlement code or billing logic.

---

## Staged RFC Roadmap and Live Status

### Landed Track A Baseline

* **`ADR-0038` (`Accepted`):** Verified execution, `replay_turns_v2`, `shadow_outbox`, and `kv_prefix_leases` ([frontier.md](./frontier.md)).
* **`RFC-A` (`Landed`):** Proof-carrying `ReviewUnit` records, `review_proof.rs`, and `Lane::Control` / `Lane::Serial` routing for `0x0DDB` / `0x0DDA` ([review.md](./review.md)).
* **`RFC-B` (`Landed`):** Cross-repo contract batches (`KERNEL_V17_DDL`, `0x0DE5..=0x0DEA`, [contracts.md](./contracts.md)).
* **`RFC-C1` (`Landed`):** Causal incident reproducers and counterfactual replay (`KERNEL_V19_DDL`, `0x0DBC..=0x0DBF`, [repro.md](./repro.md)).
* **`RFC-C2` (`Landed`):** Stateful runtime twins via `Mandrh` `fork_world()`, `RuntimeTwinProvider`, and scrubbed `OTLP` ingestion (`EXT_CAP_TWIN_V1`, `0x0D99..=0x0D9C`, [twin.md](./twin.md), [ADR-0048](../adr/0048-twin.md)).
* **`ADR-0044` (`Landed`):** Solo Multica workflow parity (`KERNEL_V20_DDL`, [multica.md](./multica.md)).
* **`RFC-H1` (`Landed`):** Lexicographic `HAVO`, taste priors, `Lane 0` `Checkers-First`, and future-cost badges (`KERNEL_V21_DDL` = `94` tables, `EXT_CAP_HAVO_V1`, `0x0DF0..=0x0DF5`, taste hardening `50f2a5765`, [attention.md](./attention.md), [ADR-0045](../adr/0045-attention.md)).
* **Checkpoint `0C` + `0C-B` (`Landed`):** External `N-1` bootstrap verifier, `DSSE` receipts, `is_bootstrap_protected_path`, scrubbed launcher, Round 1 hardening `8a9fa51a1`, and `0C-B` follow-up (`17ef46864`, `dc0354f1e`: `hub.rs` consolidation, `"srx_bootstrap_v1"` outbox, `'bootstrap:selfhost'` scope/IPC, `quorum_m >= 2`, `SqliteNonceReplayStore`, `< 5 s` `FREEZE` process-group abort, strict cross-OS sandbox env) ([bootstrap.md](./bootstrap.md), [ADR-0042](../adr/0042-bootstrap.md)).
* **`ADR-0046` (`Landed`):** Edge ingress and `ScheduledGrantV1` (`KERNEL_V22_DDL` = `95` tables, `EXT_CAP_EDGE_INGRESS_V1`, `0x0148..=0x014F`, [ingress.md](./ingress.md)).
* **`ADR-0047` (`Landed`):** Phase 0 game retirement ([ADR-0047](../adr/0047-studios.md)).
* **`RFC-H1B` (`Landed`):** Opt-in Speculative Drafts, fail-closed `PowerSourceProbe` AC gate, `KERNEL_V24_DDL` (`97` tables, `speculative_prebuilds` isolated from `shadow_outbox`), `EXT_CAP_SPECULATE_V1`, `0x0BE0..=0x0BE3` (`Lane::Control` freeze), Cedar `SpeculatePlanItem` (`inv-speculate-1..4`), `srx-dream --serve`, `srx-telemetry` counters, `srx speculate` CLI, `srx diag top`, and `0 B JS` `/speculate` UI ([speculate.md](./speculate.md), [ADR-0049](../adr/0049-speculate.md)).

### `RFC-H1C` — `Lane 1` `.wasm` Checker Lifecycle and Contention-Gated OCC (`Landed`: [checkers.md](./checkers.md), [ADR-0050](../adr/0050-checkers.md))

* Add `checker_library_stats` and `symbol_edit_leases` (`KERNEL_V25_DDL`, `99` tables) with `EXT_CAP_CHECKER_LIB_V1` in `EXT_TAG_CAP_EXT_V2`.
* Require `TwoHalvesLivenessReceipt` (one clean control and one planted defect) for promotion.
* Quarantine noisy checkers with an `srx-audit.db` tombstone and `WalkthroughRequired` alert. Require human `ApprovalReceipt` for retirement.
* Merge `crates/srx-verify/src/replay.rs` and `crates/srx-verify/src/replay_tape.rs` into one canonical CAS replay format.
* Gate `symbol_edit_leases` behind live `tier01_leaf_conflicts_total()` contention, `GraphCompleteness == Exact`, and a cap of `2` retries.

### `RFC-H2` — Delegated Policy Envelopes and Ratified Loops (`Landed`: [envelopes.md](./envelopes.md), [ADR-0052](../adr/0052-envelopes.md))

* Add `delegated_envelopes`, `ratification_proposals`, `a2a_contract_negotiations`, and `trg_org_policy_state_delegated_monotonic` (`KERNEL_V26_DDL`, `102` tables).
* Negotiate `EXT_CAP_DELEGATED_POLICY_V1` and `EXT_CAP_A2A_CONTRACT_V1` over `0x0DF9..=0x0DFF` with `< 5 s` `Lane::Control` revoke (`0x0DFC`).
* Ship curated templates with dry-run previews and one emergency command: `srx envelope revoke --all`.
* Enforce the `P-03` ceiling (`inv-envelope-1..5`): forbid standing delegation of `NonReversible`, `ForcePush`, or `DeclassificationReceipt`.

### `RFC-H3` — Off-Box `>= 64 GiB` GPU Learning and Evolution (`Landed`: [evolution.md](./evolution.md), [ADR-0053](../adr/0053-evolution.md))

* Add `lora_adapters`, `evolution_candidates`, `search_value_budgets`, and `trg_org_policy_state_evolution_monotonic` (`KERNEL_V27_DDL`, `105` tables).
* Negotiate `EXT_CAP_EVOLUTION_V1` over `0x0BE4..=0x0BE9` with `< 5 s` `Lane::Control` freeze (`0x0BE9`) and zero weights on `SelfHostedIrohRelay`.
* Enforce `inv-evolution-1..5`: `AirgapLocal` deny, `TrustRank >= 3`, canary test, `DeclassificationReceipt`, `SearchUsdCap <= 2x`, `cedar_smt` non-widening proof, and `Zone 0`/`Zone 1` lock.

### `RFC-H4` — Track B `Shulni` Semantic Graph and `WASI 0.3` (`Landed`: [Shulni `design/graph.md`](https://github.com/Tantrh/shulni/blob/main/design/graph.md), [Shulni ADR-0013](https://github.com/Tantrh/shulni/blob/main/adr/0013-graph.md))

* Landed on `Tantrh/shulni` `main` (`73c329c1`, `141c8978`, `692e01a9`, `66a7b83a`, `70f769b1`): `SRX-GRAPH-V1` semantic graph shard, `ProofCertificateV1` bundles, multi-effect `.wit` emission, and `E_SN_SECRET_WIT_EXPORT` (`SN-INV-01`).
* Keep Track A `Tantrh/sharbh` enablement gated behind `Shulni` `Gate G10` and out-of-process `Interop` under [ADR-0007](../adr/0007-sandbox.md), [ADR-0009](../adr/0009-shulini.md), and [ADR-0040](../adr/0040-convergence.md).

### External `Interop` Quarantine

* **Trustless compute markets, ZK proofs, and escrow:** Track A keeps `Mandrh` `mn-attest` TEE and UKI attestation only. Decentralized compute markets, ZK verifiers, and escrow run out-of-process behind `srx-proxy` as `UntrustedExternal`, with zero wallet or ZK crates in `L0`–`L3`.
* **Ambient spatial XR:** External peer client connects via `"xr_peer_v1"` IPC when built ([Prangri `design/xr.md`](https://github.com/Tantrh/prangri/blob/main/design/xr.md)). Sharbh core honors `P-06` §4 (zero built-in 3D canvas). Voice mutations obey `inv-4-voice-only-mutation` and `inv-8-peer-biometric-required`.

---

## One-Way Doors, Quantitative Exit Gates, and SRE Observability

### Day-1 One-Way Doors (Locked)

1. **Frozen `srx-audit.db` v1 commit order:** Write scrubbed `BLAKE3` CAS blob first, commit `srx-kernel.db` row plus `cas_pins` second, append `< 4 KiB` RFC 8785 JCS pointer third (`schema_ver: 1`). *Status: Enforced.*
2. **Wire extensibility:** Spend `0` primary `CapFlags` bits. Negotiate new tokens inside `EXT_TAG_CAP_EXT_V2 = 0x0009` with `#[serde(deny_unknown_fields)]` `*V1` DTOs. *Status: Enforced (`EXT_CAP_HAVO_V1`, `EXT_CAP_EDGE_INGRESS_V1`).*
3. **Scrubbed CAS trajectory envelope:** Record `TrustRank`, `WorkspaceTrustDecision`, `env_canon_sha256`, `parent_turn_id`, `LinearSecretMatcher` scrub, and per-session envelope key for GDPR crypto-shredding. *Status: Enforced ([ADR-0050](../adr/0050-checkers.md)).*
4. **Transactional `cas_pins`:** Insert `cas_pins(digest, owner_kind, owner_id)` inside the same SQLite transaction as any `*_cas_blake3` column. *Status: Enforced.*
5. **Raw atomic `HAVO` facts:** Store immutable raw counters keyed by `(change_id, review_id, task_id, session_id)` rather than baked composite scores. *Status: Enforced (`RFC-H1`).*
6. **Monotonic policy-epoch anchor:** Bind delegated scopes to non-rewindable `org_policy_state` triggers and Cedar `tighten_only`. *Status: Enforced.*

### Deferrable Two-Way Doors

* Exact `HAVO` display weights and uncertainty thresholds (computed at read time).
* `symbol_edit_leases` cluster heuristics (rebuildable cache from Git and CoW trees).
* `WASI 0.3` WIT bindings (coexist alongside `srx_eval_v1`).
* Empirical future-cost regression views (read-only consumers of `scip_edges`, churn, and `compute_receipts`).
* Off-box LoRA trainers, world/value model architectures, and external compute-market or XR protocols.

### Quantitative Exit Gates and Stop-Loss Triggers

| Gate | Advance Criteria | Stop-Loss Trigger |
| :--- | :--- | :--- |
| **`H0 -> H1`** (Closed) | `RFC-A` `review_proof.rs` and `Lane::Control`/`Serial` live; `ADR-0038` `Accepted`; `RFC-H1`, `RFC-H1B`, `RFC-H1C` (including canonical `replay_tape.rs` merge), and Checkpoint `0C`/`0C-B` landed. | If `srxd` idle RSS exceeds `45 MiB` (90% budget), freeze new `HAVO` and speculative additions until `L0` shrinks. |
| **`H1 -> H2`** (`v0.2.0` -> `v0.3.0+`) | `>= 500` `Trusted` (`TrustRank >= 3`) scrubbed CAS trajectories (`0` secret leaks, `0` `cas_pins` misses); `>= 25` offline replays green; `>= 15%` `HAVO` cut with `0` P0/P1 escapes (`30`-day soak); `kv_prefix_leases` hit rate `>= 85%`; `8 h` soak `<= 12 GiB` RAM. | If zero-gradient rules cut `HAVO` by `< 10%`, or speculative drafts exceed `60%` discard rate or `15%` idle CPU: disable drafts and halt LoRA spend. |
| **`H2 -> H3`** (`v0.3.0+` -> `RFC-H3`/`H4`) | `Shulni` `G10` (`10,000` differential fuzz programs) and `WASI 0.3` escape tests pass; `DEF-MN-02` PRNG reseed verified before `ForkTier::TierA`; LoRA beats baseline on held-out `srx-oracle` (`>= +5 pp` `pass^3` at `<=` USD/outcome); `0` policy-widening escapes; `100%` revoke inside `1` `policy_epoch`. | Any policy-widening escape, `DEF-MN-02` collision, holdout leak, or negative net `HAVO`/USD ROI trips `org_policy_state.freeze_epoch` and reverts to Day-1 deterministic checks. |

### 3 AM SRE Observability Invariants

* Route emergency kill-switches (`0x0DDB`, future `CMD_DELEGATED_ENVELOPE_REVOKE`, `CMD_SPECULATE_FREEZE`) strictly on `Lane::Control` (`4` permits) with `< 5 s` zero-restart enforcement.
* Separate `human_active_review_ms` from `compute_receipts.human_wait_ms` on `AdeSpanEvent` and `audit_events.ext_jcs`.
* Propagate `EXT_TAG_TRACE_CTX` (`TraceId(16) || SpanId(8)`) across `srx-index`, `srx-wasm`, `srx-dream`, `srx-bots`, `srx-remote`, and `Mandrh`.
* Expose counters in `srx diag top`: `speculative_evictions_total`, `ac_power_skips_total`, `shadow_outbox_trapped_total`, `checker_pruned_total`, `kv_prefix_lease_hit_bp`, and `delegated_envelope_denials_total`.

---

## Alternatives Considered

### Alternative A: Single Monolithic 18-Capability RFC

* **Pros:** One document holds all specs together.
* **Cons:** Collides with `ADR-0007`, `ADR-0009`, `ADR-0038`, and `ADR-0040`. Exhausts `CapFlags` and `rpc_kind`. Blocks `v0.1.0`/`v0.2.0` behind research work.
* **Reason for Rejection:** Rejected by author: seven Goldfish reviews confirmed severe scope and budget collisions; split into staged RFCs.

### Alternative B: Scalar `HAVO` North-Star Metric

* **Pros:** Easy to plot as one number.
* **Cons:** Drives unsafe click-through fatigue, micro-commit splitting, and silent regressions past `7` days.
* **Reason for Rejection:** Rejected by author: Lexicographic `HAVO` enforces Rank 1 safety floors strictly above attention effort.

### Alternative C: Day-1 Track A `WASI 0.3` Component Model

* **Pros:** Immediate capability-sealed guest components.
* **Cons:** Contradicts accepted `ADR-0007`, `ADR-0009`, and `ADR-0040`. Adds heavy host dependencies to `v0.1.0`.
* **Reason for Rejection:** Rejected by author: Track A stays on linear-memory `srx_eval_v1` and `srx-ptc` until `Shulni` passes `G10`.

### Alternative D: Speculative Drafts Inside `shadow_outbox` and Laptop `mmap` KV Sharing

* **Pros:** Reuses existing table names and local disk space.
* **Cons:** Weakens `shadow_outbox` fail-closed trapping (`inv-3e`), thrashes NVMe against `rustc`, violates `P-13`, and leaks `TrustRank 0` context.
* **Reason for Rejection:** Rejected by author: use a separate `speculative_prebuilds` table and keep shared KV forks off-box (`>= 64 GiB` GPU).

### Alternative E: Hard-Cut Horizon 3 and Horizon 4 Capabilities From the Map

* **Pros:** Shorter roadmap document.
* **Cons:** Hides Day-1 one-way-door requirements for trajectory metadata, policy-epoch anchors, and sibling repo seams.
* **Reason for Rejection:** Rejected by author: keep all `18` capabilities routed in this non-normative umbrella map with strict quarantine boundaries.

### Alternative F: In-Tree `srx-mesh` Crate or `vyuha-manifest.yaml`

* **Pros:** Centralizes mesh code and repo metadata.
* **Cons:** Breaks the `44`-crate cap (`ADR-0034`/`ADR-0040`) and `design/vyuha.md` `NG1`.
* **Reason for Rejection:** Rejected by author: reuse existing `L0`–`L4` crates and `features/ledger.yaml`.

---

## Strategic Analysis Frameworks

This umbrella map delegates deep commercial and threat tables to [sharbh.md](./sharbh.md), [business.md](./business.md), [enterprise.md](./enterprise.md), [attention.md](./attention.md), and [bootstrap.md](./bootstrap.md). The summary below covers the six standard frameworks at umbrella altitude.

### 1. SWOT Analysis

* **Strengths:** Frozen `44`-crate Rust core, landed `RFC-H1` and Checkpoint `0C` foundations, strict `P-01`–`P-15` precedence, and zero reverse Cargo edges.
* **Weaknesses:** Remaining open gates (`Mandrh` live Linux KVM multi-libc `DEF-MN-02` guest snapshot tests, `Shulni` `Gate G10` sign-off, and limited solo maintainer bandwidth).
* **Opportunities:** Early Day-1 capture of scrubbed trajectories, raw `HAVO` facts, and reusable checkers compounds over time.
* **Threats:** Premature Horizon 3 spend on noisy data, scope creep into `L0`, or unsafe autonomous delegation that bypasses `P-03`.

### 2. STRIDE Threat Model

| Threat | Umbrella Attack Surface | Primary Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Forged self-host binary or peer XR command. | External `N-1` `DSSE` bundle (`0C`) and `inv-8-peer-biometric-required`. |
| **Tampering** | Candidate weakens verifier or widens Cedar rules. | `is_bootstrap_protected_path` and `PolicyNonWideningVerifier` (`cedar_smt`). |
| **Repudiation** | Silent checker deletion or hidden taste override. | `srx-audit.db` v1 append-only tombstones and one-line taste provenance. |
| **Information Disclosure** | `TrustRank 0` taint leaks into KV forks or LoRA weights. | Zero laptop KV share; `LinearSecretMatcher` scrub; canary tests plus `DeclassificationReceipt`. |
| **Denial of Service** | Speculative builds drain battery or saturate `Lane::Review`. | `PowerSourceProbe` AC gate, `BackgroundIo (0)`, and `Lane::Control` kill-switches. |
| **Elevation of Privilege** | Standing envelope runs `ForcePush` or `NonReversible`. | `P-03` ceiling and monotonic `org_policy_state` revocation (`< 5 s`). |

### 3. Competitive Positioning and TCO

* **Differentiation:** Competitors optimize raw code generation speed. Sharbh optimizes **Lexicographic `HAVO`** with deterministic Rust verification, offline solo sovereignty, and provable policy ceilings.
* **TCO control:** Zero-gradient `Lane 0` checks and AC-only `$0.00` speculative drafts avoid constant GPU spend on `16 GiB` laptops. Managed GPU training stays optional in `Tantrh/sharbh-enterprise`.

### 4. Jobs-to-be-Done, Personas, and Switching Costs

* **Solo Rust developer:** Needs lower prompt fatigue and safe `UndoToast` defaults (`RFC-H1`, `srx --safe-mode`).
* **Platform security lead:** Needs `< 5 s` revocation, tamper-evident audit chains, and zero ambient egress (`0C`, `RFC-H2`).
* **Enterprise VP Engineering:** Needs compounding checker libraries and gated off-box adaptation (`RFC-H3`, `sharbh-enterprise`).
* **Switching costs:** Plain-English primitives and Git/file export views keep exit costs low while earned checker libraries retain value.

### 5. Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Effect | Severity | Detection | Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| Scalar metric click-through | Silent P0/P1 regression escapes | High | `30`-day escape counter | Rank 1 safety floors + `0x0DF5` `SystemicFaultStreak`. |
| Noisy trajectory training | Worse LoRA than Day-1 rules | High | Held-out `srx-oracle` A/B | Stop-loss halts `RFC-H3` if `Lane 0` cut `< 10%`. |
| Flake-induced check eviction | Security check disappears | High | `srx-audit.db` tombstone | Quarantine-first; human `ApprovalReceipt` to retire. |
| `shadow_outbox` dilution | Outbound side-effect trap fails | Critical | `shadow_outbox_trapped_total` | Separate `speculative_prebuilds` table in `RFC-H1B`. |

### 6. Go-to-Market (GTM) Strategy

* **Act 1 (`v0.1.0`–`v0.2.0`):** Ship deterministic `RFC-A`, `RFC-H1`, Checkpoint `0C`, and `RFC-H1B`/`H1C` inside public `Apache-2.0` `sharbh` to build adoption and capture Day-1 verification assets.
* **Act 2 (`v0.3.0+`):** Introduce `RFC-H2` human-ratified envelopes and `Tantrh/sharbh-enterprise` pilot packs for regulated CISOs ([enterprise.md](./enterprise.md)).
* **Act 3 (`v0.4.0+`):** Unlock optional off-box `RFC-H3` GPU fleets and post-`G10` `RFC-H4` `Shulni` artifacts once quantitative exit gates pass.

---

## Research Evidence Base

| Paper | Relation | Domain | Application in This Umbrella Map |
| :--- | :--- | :--- | :--- |
| [`10.1145/224056.224075`](https://doi.org/10.1145/224056.224075) | `adopt` | [orchestration](../research/orchestration.md) | Micro-kernel isolation supports the `< 50 MiB` `srxd` idle RSS cap and lazy worker boundaries. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` deny-wins policy underpins `tighten_only` envelopes and `inv-havo-*` rules. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` separates trusted control flow from `TrustRank 0` inputs across trajectories and A2A. |
| [`2511.18397v1`](https://arxiv.org/abs/2511.18397v1) | `threat` | [security](../research/security.md) | Reward-hacking evidence justifies Rank 1 Lexicographic `HAVO` safety floors. |
| [`2512.15374v3`](https://arxiv.org/abs/2512.15374v3) | `validate` | [memory](../research/memory.md) | `SCOPE` supports Day-1 zero-gradient AST rules and deterministic taste priors. |
| [`in-toto` (`W2967772953`)](https://openalex.org/W2967772953) | `adopt` | [security](../research/security.md) | Cryptographic layout attestations ground Checkpoint `0C` `N-1` bootstrap verification. |
| [`2403.19708v3`](https://arxiv.org/abs/2403.19708v3) | `adopt` | [decoding](../research/decoding.md) | `CachedAttention` informs `kv_prefix_leases` routing without laptop `mmap` sharing. |
| [`2509.21240v3`](https://arxiv.org/abs/2509.21240v3) | `validate` | [agents](../research/agents.md) | `Tree-GRPO` guides `parent_turn_id` lineage for future off-box `RFC-H3` fork rollouts. |
| [`2511.16858v3`](https://arxiv.org/abs/2511.16858v3) | `threat` | [agents](../research/agents.md) | Test-overfitting risks ground external `N-1` self-host judging in Checkpoint `0C`. |
| [`2612.06013v1`](https://arxiv.org/abs/2612.06013v1) | `adopt` | [verification](../research/verification.md) | Hardened checker testing grounds independent evaluation and `TwoHalvesLivenessReceipt`. |

---

## Registration and Maintenance Plan

### Files Updated With This Map

* [design/havo.md](./havo.md) (`Create`): Non-normative `18`-capability umbrella map.
* [design/README.md](./README.md) (`Modify`): Register `havo.md` above `attention.md`.
* [tools/srx-docgen/src/render.rs](../tools/srx-docgen/src/render.rs) (`Modify`): Add `havo.md` to `readme_research_drawer` and `support_docs`.
* [features/catalog.yaml](../features/catalog.yaml) (`Modify`): Add `design/havo.md` to `frontier-and-havo-drafts`.
* [README.md](../README.md) and [SUPPORT.md](../SUPPORT.md) (`Regenerate`): Synced by `srx-flow xtask docs sync`.

### Status Update Rule

Update the `Live Status` column in the 18-capability table and the `Staged RFC Roadmap` section whenever `0C-B`, `RFC-H1B`, `RFC-H1C`, `RFC-H2`, `RFC-H3`, or `RFC-H4` lands on `origin/main` or passes an exit gate.
