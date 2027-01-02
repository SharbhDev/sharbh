# RFC-H3: Off-Box GPU LoRA Adaptation, Probabilistic Value Ranking, and Non-Widening Evolution

* **Author:** Sarvex ☠ Jatasra (@sarvex) <sarvex.jatasra@gmail.com>
* **Version:** `0.0.1`
* **Status:** Implemented (`ec0cd93ef`, `6172bd434`, `2c1cd1df1`, [ADR-0053](../adr/0053-evolution.md))
* **Date:** `2027-01-01`
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **References:** [Design Index](./README.md) | [HAVO Umbrella](./havo.md) | [RFC-H1 Attention](./attention.md) | [RFC-H1B Speculate](./speculate.md) | [RFC-H1C Checkers](./checkers.md) | [RFC-H2 Envelopes](./envelopes.md) | [Checkpoint 0C Bootstrap](./bootstrap.md) | [Frontier](./frontier.md) | [Convergence](./convergence.md) | [Enterprise](./enterprise.md) | [Business Model](./business.md) | [ADR-0020: Commercial](../adr/0020-commercial.md) | [ADR-0033: Mandrh](../adr/0033-mandrh.md) | [ADR-0034: Rings](../adr/0034-rings.md) | [ADR-0038: Frontier](../adr/0038-frontier.md) | [ADR-0040: Convergence](../adr/0040-convergence.md) | [ADR-0041: Schema](../adr/0041-schema.md) | [ADR-0045: Attention](../adr/0045-attention.md) | [ADR-0049: Speculate](../adr/0049-speculate.md) | [ADR-0053: Evolution](../adr/0053-evolution.md) | [Core Principles](../principles/README.md) | [Workspace Rules](../AGENTS.md)

---

## Glossary

| Term | Definition |
| :--- | :--- |
| `Canary Extraction Test` | Blind security check that attempts to recover planted canary secrets from a candidate LoRA adapter. |
| `ChangeValueRanker` | Off-box probabilistic model that ranks partial edits to prune search branches without authority to emit `Verified`. |
| `LocalOracleBarrier` | Holdout isolation boundary in [barrier.rs](../crates/srx-oracle/src/barrier.rs) that blocks training and search from reading eval suites. |
| `LoraJobAdapter` | Trait contract that schedules nightly per-repo LoRA training on off-box `>= 64 GiB` GPU hosts. |
| `PolicyNonWideningVerifier` | SMT check via `srx-verify::cedar_smt` that proves an evolved candidate never widens `baseline.cedar`. |
| `Probabilistic Heuristic` | Non-deterministic rank or weight estimate that never overrides a deterministic compiler, AST, or SMT check. |
| `SearchUsdCap` | Hard spend limit equal to at most `2x` the single-shot baseline budget for guided branch search. |
| `Zone 0/Zone 1 Lock` | SHA-256 immutability pin over system safety prefixes that prevents evolved prompts from mutating core invariants. |

---

## Overview

`RFC-H3` defines three Horizon-3 self-improvement capabilities executed strictly on off-box `>= 64 GiB` GPU hosts inside the frozen `44`-crate Track A architecture:

1. **Nightly per-repo LoRA and off-box context forks (`#11`):** Distill scrubbed `TrustRank >= 3` trajectories into repo-specific adapters pinned to `base_model_sha256`.
2. **Code world model and guided search (`#12`):** Use `ChangeValueRanker` inside `srx-agent::runtime` (`CouncilRuntime`, `HyperplanRuntime`) under `SearchUsdCap <= 2x` single-shot spend.
3. **Evolving agent populations (`#13`):** Mutate prompts, tools, and heuristics in `srx-dream` under `PolicyNonWideningVerifier` and `Zone 0/Zone 1 Lock`.

Execution starts only after `H1 -> H2` and `H2 -> H3` exit gates pass ([havo.md](./havo.md)): `>= 500` clean `TrustRank >= 3` trajectories, `>= 15%` zero-gradient `HAVO` cut, and `>= +5 pp` `pass^3` on held-out `srx-oracle` at `<=` USD per verified outcome.

This RFC targets `KERNEL_V27_DDL` (`105` tables, additive after `RFC-H2` `KERNEL_V26_DDL` = `102` tables), spends `0` primary `CapFlags` bits, allocates `0x0BE4..=0x0BE9` inside the reserved `DREAM` range (`0x0BEA..=0x0BFF` stays free), and keeps `srx-audit.db` frozen at `user_version = 1`.

---

## The Problem

Training on raw execution traces or deploying learned weights carelessly introduces five concrete failure modes:

1. **Laptop exhaustion:** Running LoRA training or disk/`mmap` KV tensor caches on `16 GiB` laptops violates `P-13` and stalls foreground Rust compiles.
2. **Taint and secret memorization:** Training on `TrustRank 0` inputs or unscrubbed logs bakes secrets and prompt injections straight into model weights.
3. **Reward hacking on holdouts:** Unisolated value rankers overfit `srx-oracle` holdouts or label weak changes `Verified` without deterministic checks.
4. **Silent policy drift:** Evolving agent prompts and tool configs can rewrite safety prefixes or widen Cedar permissions if unchecked.
5. **Relay saturation:** Pushing `100–500 MiB` adapter weights through the `16 MiB` `SelfHostedIrohRelay` lane disrupts interactive supervision traffic.

`RFC-H3` eliminates all five risks through off-box GPU isolation, `AirgapLocal` denial, blind eval + canary gates, `cedar_smt` proofs, and `Lane::Control` freeze.

---

## Goals

* Confine all LoRA training and shared immutable KV forks strictly to off-box `>= 64 GiB` GPU hosts (`min_host_vram_gib >= 64`).
* Require `TrustRank >= 3` scrubbed `ReplayTapeV2` datasets, `base_model_sha256` provenance, blind `srx-oracle` gain (`>= +5 pp` `pass^3`), `0` canary leaks, and human `DeclassificationReceipt` before LoRA promotion.
* Restrict `ChangeValueRanker` to `Probabilistic Heuristic` branch ranking with zero holdout access and `SearchUsdCap <= 2x` single-shot budget.
* Require `srx-verify::cedar_smt` non-widening proofs, intact `Zone 0/Zone 1 Lock` hashes, and `trust_rank <= min(sources)` on every evolved agent candidate.
* Keep `0` primary `CapFlags` bits spent, `0` new Track A crates (`44` frozen), and `< 5 s` emergency rollback via `CMD_EVOLUTION_FREEZE` (`0x0BE9`, `Lane::Control`).

## Non-Goals

* Training LoRA adapters or sharing `mmap` KV caches locally on `16 GiB` laptops (`P-13`).
* Transferring `100–500 MiB` adapter weights over the `16 MiB` `SelfHostedIrohRelay` lane.
* Letting `ChangeValueRanker` emit `Verified`, skip deterministic `Lane 0`/`Lane 1` checks, or read `LocalOracleBarrier` holdouts.
* Delivering `Shulni` content-addressed semantic graphs or `WASI 0.3` emission (owned by `RFC-H4` post-`G10`).
* Adding commercial fleet orchestration code inside public `Tantrh` repositories (`Tantrh/sharbh-enterprise` consumes `Apache-2.0` traits one-way per [ADR-0020](../adr/0020-commercial.md)).

## Open Questions

* **`OQ-H3-1` (Resolved — Weight transport):** Off-box adapter weights use `LoraWeightTransport::MtlsArtifactStore` or `LoraWeightTransport::OciRegistry`. `SelfHostedIrohRelay` is disallowed.
* **`OQ-H3-2` (Resolved — Canary corpus size):** Nightly LoRA promotion requires `MIN_LORA_CANARY_CORPUS_SIZE = 64` synthetic canaries with `leaks_found == 0`.
* **`OQ-H3-3` (Resolved — Retention window):** Superseded LoRA weights retain `LORA_ROLLBACK_RETENTION_GENERATIONS = 2` rollback generations in off-box CAS.
* **`OQ-H4` (Resolved — GPU baseline):** Blind held-out `srx-oracle` `eval_runs` plus `ADEMark` task suites gate promotion (`>= +500` bp `pass^3`, `<=` USD per verified outcome, `64` synthetic canaries with `0` leaks, and signed `DeclassificationReceipt`; `inv-evolution-2`, [ADR-0053](../adr/0053-evolution.md)).

### Delivery Status

* **Commit 1 (`ec0cd93ef`):** Added `srx-proto::evolution` (`EXT_CAP_EVOLUTION_V1`, `0x0BE4..=0x0BE9`), Cedar `inv-evolution-1..5`, `EvolutionExtV1` (`"srx_evolution_v1"`), and `KERNEL_V27_DDL` (`105` tables).
* **Commit 2 (`6172bd434`):** Added off-box GPU seams across `srx-telemetry`, `srx-remote`, `srx-llm`, `srx-agent`, `srx-verify`, `srx-oracle`, and `srx-dream`.
* **Commit 3 (`2c1cd1df1`):** Wired `srxd` RPCs (`Lane::Control` `< 5 s` freeze on `0x0BE9`), `srx evolution` CLI, `srx diag top` counters, and `0 B JS` `srx-web` `/evolution`.

---

## Critical User Journeys (CUJs)

### CUJ 1: Nightly Off-Box LoRA Training and Gated Promotion

* **Given:** `H2 -> H3` gates are green, `airgapLocal == false`, and an off-box host reports `>= 64 GiB` VRAM via `FederatedDispatchRouter`.
* **When:** The operator submits `CMD_LORA_JOB_SUBMIT` (`0x0BE4`) over scrubbed `TrustRank >= 3` `ReplayTapeV2` bundles produced by `srx-telemetry::distill`.
* **Then:** The GPU host trains the adapter pinned to `base_model_sha256`, `srx-oracle` runs blind `eval_runs` (`>= +5 pp` `pass^3`) and the `Canary Extraction Test` (`0` leaks), and Sharbh promotes the adapter via `0x0BE6` only after a human signs a `DeclassificationReceipt`.

### CUJ 2: Guided Search Within `SearchUsdCap <= 2x`

* **Given:** A multi-branch task runs inside `srx-agent::runtime` (`CouncilRuntime` or `HyperplanRuntime`).
* **When:** `ChangeValueRanker` scores partial edits keyed to `replay_turns_v2.parent_turn_id`.
* **Then:** Sharbh prunes low-value dead ends before full test runs, caps spend at `<= 2x` the single-shot budget (`search_value_budgets`), and requires every surviving candidate to pass deterministic `Lane 0`/`Lane 1` checks.

### CUJ 3: Non-Widening Agent Population Evolution

* **Given:** `srx-dream` proposes a prompt, tool, or heuristic mutation derived from `TrustRank >= 3` sessions.
* **When:** `PolicyNonWideningVerifier` validates the candidate with `srx-verify::cedar_smt` and checks `zone01_hash_sha256`.
* **Then:** Only candidates with zero policy widening, intact `Zone 0/Zone 1 Lock`, and improved held-out `srx-oracle` metrics reach human review on `0x0BE8`.

### CUJ 4: Instant Emergency Freeze on Regression or Leak

* **Given:** Monitoring or red-team testing detects a policy-widening attempt, canary leak, holdout probe hit, or negative net `HAVO`/USD ROI.
* **When:** An operator or stop-loss monitor calls `CMD_EVOLUTION_FREEZE` (`0x0BE9`, `Lane::Control`).
* **Then:** `srxd` advances `org_policy_state` `'evolution:*'` in `< 5 s`, disables adapters and evolved prompts, reverts cleanly to Day-1 deterministic rules, and appends `"srx_evolution_v1"` to `srx-audit.db`.

---

## Technical Plan (Architecture)

```mermaid
flowchart LR
    subgraph L0["L0 Core (srxd stays under 50 MiB)"]
        PRT["srx-proto (evolution.rs)"]
        POL["srx-policy (inv-evolution-1..5)"]
        DB["srx-store (KERNEL_V27_DDL, 105 Tables)"]
        AUD["srx-kernel (audit srx_evolution_v1)"]
        DMN["srxd (Control 0x0BE9, Review, Serial)"]
    end
    subgraph L1L2["L1-L2 Local Seams"]
        LLM["srx-llm (LoRA load, base SHA-256)"]
        AGT["srx-agent::runtime (Council, Hyperplan)"]
        VER["srx-verify (cedar_smt)"]
        ORC["srx-oracle (LocalOracleBarrier)"]
        DRM["srx-dream (evolution worker)"]
    end
    subgraph L3L4["L3-L4 Off-Box Dispatch"]
        TEL["srx-telemetry::distill"]
        REM["srx-remote (FederatedDispatchRouter)"]
        CLU["srx-cluster (StateSyncAdapter)"]
    end
    GPU["Off-Box GPU Host (64 GiB or Larger)"]
    ENT["sharbh-enterprise (Optional Fleet Trainer)"]
    PRT --> POL
    POL --> DMN
    DMN --> DB
    DMN --> AUD
    DMN --> AGT
    DMN --> VER
    DMN --> ORC
    DMN --> DRM
    DRM --> TEL
    DMN --> REM
    REM --> GPU
    GPU -. "Weights outside Iroh relay" .-> LLM
    CLU -. "One-Way Consumer" .-> ENT
```

### 1. Wire Contract (`crates/srx-proto/src/evolution.rs`, `version.rs`)

* **Capability token:** Add `EXT_CAP_EVOLUTION_V1 = "evolution_v1"` inside `EXT_TAG_CAP_EXT_V2 = 0x0009`. Spend `0` primary `CapFlags` bits.
* **Opcode allocation inside `DREAM` block (`0x0BE4..=0x0BE9`, leaves `0x0BEA..=0x0BFF` free):**

| Constant | Opcode | `srxd` Lane | Purpose |
| :--- | :--- | :--- | :--- |
| `CMD_LORA_JOB_SUBMIT` | `0x0BE4` | `Lane::Serial` | Queue an off-box `>= 64 GiB` GPU training job. |
| `CMD_LORA_ADAPTER_LIST` | `0x0BE5` | `Lane::Review` | List candidate, promoted, and frozen LoRA adapters. |
| `CMD_LORA_ADAPTER_PROMOTE` | `0x0BE6` | `Lane::Serial` | Promote adapter with blind eval, canary pass, and `DeclassificationReceipt`. |
| `CMD_EVOLUTION_CANDIDATE_LIST` | `0x0BE7` | `Lane::Review` | List evolved prompt, tool, and heuristic candidates. |
| `CMD_EVOLUTION_CANDIDATE_PROMOTE` | `0x0BE8` | `Lane::Serial` | Promote verified non-widening candidate after human review. |
| `CMD_EVOLUTION_FREEZE` | `0x0BE9` | `Lane::Control` | Emergency `< 5 s` freeze (`4` permits) reverting to Day-1 rules. |

* **Versioned DTOs (`#[serde(deny_unknown_fields)]`):** `LoraJobSpecV1`, `LoraAdapterRecordV1`, `EvolutionCandidateV1`, `SearchValueBudgetV1`, `EvolutionFreezeReqV1`.

### 2. Storage Contract (`KERNEL_V27_DDL`, `105` Tables)

Add three `STRICT` tables and one monotonic trigger in `crates/srx-store/src/ddl.rs` after `RFC-H2` `KERNEL_V26_DDL` (`102` tables). Omit `IF NOT EXISTS` and run `.pre-v27.bak` CoW backup (with synced regular-copy fallback on ext4 and Windows).

```sql
CREATE TABLE lora_adapters (
    adapter_id                     BLOB PRIMARY KEY CHECK (length(adapter_id) = 16),
    workspace_id                   BLOB NOT NULL CHECK (length(workspace_id) = 16),
    base_model_sha256              BLOB NOT NULL CHECK (length(base_model_sha256) = 32),
    weights_blake3                 BLOB NOT NULL CHECK (length(weights_blake3) = 32),
    training_manifest_blake3       BLOB NOT NULL CHECK (length(training_manifest_blake3) = 32),
    declassification_receipt_blake3 BLOB NULL CHECK (declassification_receipt_blake3 IS NULL OR length(declassification_receipt_blake3) = 32),
    min_host_vram_gib              INTEGER NOT NULL CHECK (min_host_vram_gib >= 64),
    canary_pass                    INTEGER NOT NULL DEFAULT 0 CHECK (canary_pass IN (0, 1)),
    eval_pass3_delta_bp            INTEGER NOT NULL DEFAULT 0,
    state                          TEXT NOT NULL CHECK (state IN ('Queued','Trained','EvalPassed','Promoted','Frozen','Retired')),
    created_ns                     INTEGER NOT NULL
) STRICT;

CREATE TABLE evolution_candidates (
    candidate_id                    BLOB PRIMARY KEY CHECK (length(candidate_id) = 16),
    workspace_id                    BLOB NOT NULL CHECK (length(workspace_id) = 16),
    cedar_non_widening_proof_blake3 BLOB NOT NULL CHECK (length(cedar_non_widening_proof_blake3) = 32),
    source_min_trust_rank           INTEGER NOT NULL CHECK (source_min_trust_rank BETWEEN 0 AND 4),
    zone01_hash_sha256              BLOB NOT NULL CHECK (length(zone01_hash_sha256) = 32),
    eval_pass3_bp                   INTEGER NOT NULL CHECK (eval_pass3_bp BETWEEN 0 AND 10000),
    usd_per_outcome_micro           INTEGER NOT NULL CHECK (usd_per_outcome_micro >= 0),
    state                           TEXT NOT NULL CHECK (state IN ('Draft','Verified','Promoted','Frozen','Rejected')),
    created_ns                      INTEGER NOT NULL
) STRICT;

CREATE TABLE search_value_budgets (
    budget_id                 BLOB PRIMARY KEY CHECK (length(budget_id) = 16),
    run_id                    BLOB NOT NULL CHECK (length(run_id) = 16),
    single_shot_cap_micro_usd INTEGER NOT NULL CHECK (single_shot_cap_micro_usd >= 0),
    search_cap_micro_usd      INTEGER NOT NULL CHECK (search_cap_micro_usd <= single_shot_cap_micro_usd * 2),
    spent_micro_usd           INTEGER NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
    created_ns                INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_org_policy_state_evolution_monotonic
BEFORE UPDATE ON org_policy_state
WHEN OLD.org_scope LIKE 'evolution:%'
 AND (NEW.policy_epoch < OLD.policy_epoch OR NEW.freeze_epoch < OLD.freeze_epoch)
BEGIN
    SELECT RAISE(ABORT, 'srx-kernel.db org_policy_state evolution epochs are monotonic');
END;
```

* **Transactional `cas_pins`:** Pin `weights_blake3`, `training_manifest_blake3`, `declassification_receipt_blake3`, and `cedar_non_widening_proof_blake3` inside the same SQLite transaction.
* **Frozen `srx-audit.db` v1 namespace:** Record submit, eval, promote, reject, and freeze events under `"srx_evolution_v1"` (`<= 2048` bytes, `schema_ver: 1`) in `audit_events.ext_jcs`.

### 3. Nightly LoRA, Guided Search, and Non-Widening Evolution

* **`LoraJobAdapter` (`srx-remote`, `srx-telemetry::distill`, `srx-llm`):** `FederatedDispatchRouter` and `PipelineGangCoordinator` require `min_host_vram_gib >= 64` and refuse to carry adapter weights over the `16 MiB` `SelfHostedIrohRelay` lane. `srx-telemetry::distill` exports scrubbed `TrustRank >= 3` canonical `ReplayTapeV2` bundles. `srx-llm` validates `base_model_sha256` before mounting a promoted adapter.
* **`ChangeValueRanker` (`srx-agent::runtime`, `srx-oracle`):** Composes with `CouncilRuntime` and `HyperplanRuntime` (`crates/srx-agent/src/runtime.rs`) using `replay_turns_v2.parent_turn_id`. Emits `Probabilistic Heuristic` rank only, never calls `Verified`, never accesses `LocalOracleBarrier` holdouts, and respects `search_value_budgets` (`<= 2x` single-shot).
* **`PolicyNonWideningVerifier` (`srx-dream`, `srx-verify::cedar_smt`):** `srx-dream` proposes bounded prompt/tool/heuristic mutations. `srx-verify::cedar_smt` proves Cedar non-widening monotonicity. `zone01_hash_sha256` pins `Zone 0` and `Zone 1` system prefixes, and `source_min_trust_rank` prevents taint upgrades (`trust_rank <= min(sources)`).
* **State custody:** `srx-cluster::sync::StateSyncAdapter` (`L4`) stays zero-dependency (`K-INV-15` intact). Managed fleet training lives strictly in one-way consumer `Tantrh/sharbh-enterprise`.

### 4. Cedar Policy (`inv-evolution-1..5`)

* **`inv-evolution-1`:** Forbid LoRA training or export when `airgapLocal == true` or `sourceMinTrustRank < 3`.
* **`inv-evolution-2`:** Forbid `PromoteLoraAdapter` unless `canaryPass == true`, `evalPass3DeltaBp >= 500`, `hasDeclassificationReceipt == true`, and actor is human.
* **`inv-evolution-3`:** Forbid `ChangeValueRanker` from emitting `Verified` or accessing `LocalOracleBarrier` holdouts.
* **`inv-evolution-4`:** Forbid `PromoteEvolutionCandidate` without verified `cedar_smt` non-widening proof and matching `zone01_hash_sha256`.
* **`inv-evolution-5`:** Forbid `LoraJobSubmit`, promote actions, and `EvolutionFreeze` from `Agent`, `Worker`, `Plugin`, `TvKiosk`, `KioskViewer`, and `Observer`.

---

## Alternatives Considered

### Alternative A: Train LoRA or Share `mmap` KV Caches on `16 GiB` Laptops

* **Pros:** Zero remote GPU requirement.
* **Cons:** Violates `P-13`, thrashes NVMe against `rustc`, and leaks `TrustRank 0` context across worktrees.
* **Reason for Rejection:** Rejected by author: restrict LoRA training and shared immutable KV forks to off-box `>= 64 GiB` GPU hosts.

### Alternative B: Let `ChangeValueRanker` Mark Changes `Verified`

* **Pros:** Skips deterministic test suites on high-confidence candidates.
* **Cons:** Turns a probabilistic estimate into a merge gate and invites silent regression escapes.
* **Reason for Rejection:** Rejected by author: keep `ChangeValueRanker` strictly as a branch-pruning heuristic before `Lane 0`/`Lane 1` checks.

### Alternative C: Auto-Promote Evolved Prompts Without `cedar_smt` or `Zone 0/Zone 1 Lock`

* **Pros:** Faster evolutionary iteration cycles.
* **Cons:** Allows reward-hacking drift to rewrite safety prefixes or widen Cedar permissions.
* **Reason for Rejection:** Rejected by author: require `cedar_smt` non-widening proofs, `zone01_hash_sha256`, and human promotion.

### Alternative D: Tunnel `100–500 MiB` Adapter Weights Over `SelfHostedIrohRelay`

* **Pros:** Reuses the existing NAT traversal relay.
* **Cons:** Exceeds the `16 MiB` relay budget and stalls interactive supervision traffic.
* **Reason for Rejection:** Rejected by author: route large weights over a separate authenticated off-box transfer path.

---

## Strategic Analysis Frameworks

### 1. SWOT Analysis

* **Strengths:** Reuses `srx-telemetry::distill`, `srx-llm`, `srx-agent::runtime`, `srx-oracle`, `srx-dream`, `srx-remote`, `srx-cluster`, and `srx-verify::cedar_smt` with zero new crates.
* **Weaknesses:** Requires `>= 64 GiB` off-box GPU hardware and `>= 500` clean trajectories before activation.
* **Opportunities:** Turns verified organization-specific history into measurable `pass^3` gains over baseline models.
* **Threats:** Secret memorization, holdout leakage, or wasted GPU spend if Day-1 data stays noisy.

### 2. STRIDE Threat Model

| Threat | Surface | Mitigation |
| :--- | :--- | :--- |
| **Spoofing** | Poisoned adapter swapped onto wrong base model. | `base_model_sha256` and `weights_blake3` pins. |
| **Tampering** | Evolved prompt rewrites safety prefix or Cedar rules. | `zone01_hash_sha256` lock and `inv-evolution-4` (`cedar_smt`). |
| **Repudiation** | Unrecorded promotion or silent freeze bypass. | `"srx_evolution_v1"` hash-chained audit entries. |
| **Disclosure** | Secret leaks into LoRA weights or exits air-gap. | `TrustRank >= 3`, `AirgapLocal` deny, canary test, `DeclassificationReceipt`. |
| **DoS** | Guided search burns runaway tokens or floods relay. | `SearchUsdCap <= 2x` check and relay block for weights. |
| **EoP** | Value ranker marks unverified change `Verified`. | `inv-evolution-3` restricts ranker to heuristic scores only. |

### 3. Competitive Positioning and TCO

* **Differentiation:** Competitors retrain blindly on raw logs without taint tracking or holdout barriers. Sharbh gates every weight and prompt update with deterministic proofs and canary tests.
* **TCO impact:** `SearchUsdCap <= 2x` and the `H1 -> H2` stop-loss prevent GPU spending until zero-gradient rules prove headroom.

### 4. Jobs-to-be-Done, Personas, and Switching Costs

* **Platform AI lead:** Wants nightly repo adaptation that beats baseline `pass^3` with auditable rollback in `< 5 s`.
* **CISO:** Needs mathematical proof that learning cannot widen Cedar policies or exfiltrate `TrustRank 0` secrets.
* **Switching costs:** Adapters pin to open `base_model_sha256` hashes and portable `ReplayTapeV2` CAS datasets.

### 5. Failure-Mode and Effects Analysis (FMEA)

| Failure Mode | Severity | Mitigation |
| :--- | :--- | :--- |
| Secret memorized in nightly LoRA weights | Critical | `Canary Extraction Test` + human `DeclassificationReceipt` + freeze. |
| Negative net `HAVO`/USD ROI after promotion | High | Stop-loss trips `org_policy_state` `'evolution:*'` and reverts to Day-1 rules. |
| Holdout leakage into `ChangeValueRanker` | Critical | `LocalOracleBarrier` + `inv-evolution-3` access deny. |

### 6. Go-to-Market (GTM) Strategy

* Keep `RFC-H3` strictly gated behind `v0.4.0+` after `H1 -> H2` and `H2 -> H3` gates pass. Open trait seams live in `Apache-2.0` `sharbh`; managed fleet training runs inside private `Tantrh/sharbh-enterprise` ([enterprise.md](./enterprise.md)).

---

## Research Evidence Base

| Paper | Relation | Domain | Application in This RFC |
| :--- | :--- | :--- | :--- |
| [`2505.10978v3`](https://arxiv.org/abs/2505.10978v3) | `validate` | [agents](../research/agents.md) | `GiGPO` informs anchor-state exports for scrubbed `ReplayTapeV2` distillation. |
| [`2509.21240v3`](https://arxiv.org/abs/2509.21240v3) | `validate` | [agents](../research/agents.md) | `Tree-GRPO` guides `parent_turn_id` prefix-shared fork rollouts in guided search. |
| [`2503.14476v2`](https://arxiv.org/abs/2503.14476v2) | `baseline` | [agents](../research/agents.md) | `DAPO` supplies the open RLVR baseline for off-box `v0.4.0+` training hosts. |
| [`2503.20783v2`](https://arxiv.org/abs/2503.20783v2) | `validate` | [agents](../research/agents.md) | `Dr. GRPO` informs token-efficiency scoring alongside `pass^3`. |
| [`2510.11967v1`](https://arxiv.org/abs/2510.11967v1) | `adopt` | [agents](../research/agents.md) | `FoldGRPO` backs compact handoff packets across `CouncilRuntime` search branches. |
| [`2403.19708v3`](https://arxiv.org/abs/2403.19708v3) | `adopt` | [decoding](../research/decoding.md) | `CachedAttention` informs off-box immutable KV fork reuse. |
| [`2512.15374v3`](https://arxiv.org/abs/2512.15374v3) | `validate` | [memory](../research/memory.md) | `SCOPE` supports baseline comparison against zero-gradient rules before LoRA spend. |
| [`2511.18397v1`](https://arxiv.org/abs/2511.18397v1) | `threat` | [security](../research/security.md) | Reward-hacking risks motivate `LocalOracleBarrier` and `inv-evolution-3`. |
| [`10.1145/3649835`](https://doi.org/10.1145/3649835) | `adopt` | [security](../research/security.md) | `Cedar` deny-wins policies enforce `inv-evolution-1..5` and non-widening proofs. |
| [`2503.18813v2`](https://arxiv.org/abs/2503.18813v2) | `adopt` | [security](../research/security.md) | `CaMeL` enforces `source_min_trust_rank >= 3` and `trust_rank <= min(sources)`. |

---

## Detailed Implementation Plan

### Target Files to Create or Modify

1. `crates/srx-proto/src/evolution.rs` (`Create`), `version.rs` (`Modify`), `lib.rs` (`Modify`): `EXT_CAP_EVOLUTION_V1`, `0x0BE4..=0x0BE9`, and versioned DTOs.
2. `crates/srx-policy/schema/srx.cedarschema`, `policies/baseline.cedar`, `tests/evolution_policy.rs` (`Modify`/`Create`): Actions and `inv-evolution-1..5`.
3. `crates/srx-store/src/ddl.rs` and `evolution.rs` (`Modify`/`Create`): `KERNEL_V27_DDL` (`105` tables), three `STRICT` tables, `trg_org_policy_state_evolution_monotonic`, transactional `cas_pins`.
4. `crates/srx-kernel/src/audit.rs` (`Modify`): `"srx_evolution_v1"` `ext_jcs` namespace (`<= 2048` bytes).
5. `crates/srx-telemetry/src/distill.rs` (`Modify`): Enforce `TrustRank >= 3` scrubbed canonical `ReplayTapeV2` export.
6. `crates/srx-remote/src/dispatch.rs` (`Modify`): Enforce `min_host_vram_gib >= 64` and block relay lane for weights.
7. `crates/srx-llm/src/` (`Modify`): Add `base_model_sha256`-checked LoRA adapter load seam.
8. `crates/srx-agent/src/runtime.rs` (`Modify`): Plug `ChangeValueRanker` into `CouncilRuntime` and `HyperplanRuntime` under `SearchUsdCap <= 2x`.
9. `crates/srx-verify/src/cedar_smt.rs`, `crates/srx-oracle/src/barrier.rs`, `crates/srx-dream/src/worker.rs` (`Modify`): Non-widening proof, canary gate, and bounded evolution ticks.
10. `crates/srxd/src/rpc_lanes.rs` and `evolution.rs` (`Modify`/`Create`): Route `0x0BE9` (`Control`), `0x0BE5`/`0x0BE7` (`Review`), `0x0BE4`/`0x0BE6`/`0x0BE8` (`Serial`).

### Verification Plan

* Run `cargo test -p srx-policy --test evolution_policy` verifying `inv-evolution-1..5` deny air-gap export, taint upgrades, holdout access, and unapproved promotes.
* Run `cargo test -p srx-store` verifying `KERNEL_V26_DDL -> KERNEL_V27_DDL` backup/rollback, `CHECK (min_host_vram_gib >= 64)`, `CHECK (search_cap_micro_usd <= single_shot_cap_micro_usd * 2)`, and monotonic trigger.
* Verify `CMD_EVOLUTION_FREEZE` halts active jobs in `< 5 s` while `Lane::Review` is saturated.
* Verify `srx-xtask arch check --strict` and `srx-xtask docs check` pass with `44` crates unchanged and zero `srx-cluster` dependencies.
